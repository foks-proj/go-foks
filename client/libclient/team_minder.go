// Copyright (c) 2025 ne43, Inc.
// Licensed under the MIT License. See LICENSE in the project root for details.

package libclient

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/foks-proj/go-foks/lib/core"
	"github.com/foks-proj/go-foks/lib/team"
	"github.com/foks-proj/go-foks/proto/lcl"
	proto "github.com/foks-proj/go-foks/proto/lib"
	"github.com/foks-proj/go-foks/proto/rem"
)

type TeamMinderTestHooks struct {
	PostChainHook func() error

	// AllowAdHocTeamEdits disables the client-side guard that forbids editing
	// ad-hoc teams, so tests can confirm the server rejects such edits on its
	// own. Production code never sets this.
	AllowAdHocTeamEdits bool

	// AdHocMutateFoundingMembers, if set, rewrites the ad-hoc founding member
	// roles in place just before the eldest link is built and signed. It lets a
	// test submit a membership the client would otherwise refuse (e.g. a remote
	// user or a team) so it can confirm the server's team player rejects it.
	// Production code never sets this.
	AdHocMutateFoundingMembers func([]proto.MemberRole)
}

// teamEditorTestOpts returns the test-only overrides to apply to TeamEditors
// constructed by this minder, or nil in production (the common case).
func (t *TeamMinder) teamEditorTestOpts() *teamEditorTestOpts {
	if t.TestHooks == nil || !t.TestHooks.AllowAdHocTeamEdits {
		return nil
	}
	return &teamEditorTestOpts{allowAdHocEdit: t.TestHooks.AllowAdHocTeamEdits}
}

type teamCert struct {
	cert rem.TeamCert
	gen  proto.Generation
}

type inboxCacheRow struct {
	row  lcl.TeamInboxRow
	team proto.FQTeam
}

// TeamMinder is a high-level class that is in charge of managing all of the user's
// teams, via some combination of team loader, and team membership loader. There should
// be one per active user, since each active user has their own team memberships.
type TeamMinder struct {
	au *UserContext

	exploreMu sync.Mutex
	// The team membership wrapper for the current user. We'll have others for
	// the teams that we are members of.
	userTMW *TeamMembershipLoaderAndWrapper

	indexMu sync.RWMutex
	// Master list of all loaded teams, we just hold onto the wrappers, not the full
	// loaders. We might change this.
	loadedTeams map[proto.FQTeam]*TeamRecord
	// Various indices to drive lookups based on different query combinations. They point
	// back into the loadedTeams map.
	teamIndex map[proto.FQTeamString]proto.FQTeam
	// persistedNames memoizes what persistTeamNameLookups already wrote, so
	// re-explorations don't rewrite identical rows. Guarded by indexMu.
	persistedNames map[proto.FQTeamString]proto.FQTeam
	// When the last indexing happened
	lastIndex time.Time
	// map of mashed adhoc teamIDs to their
	adhHocTeamIndex map[proto.FQAdHocTeamString]proto.FQTeam

	certsMu sync.Mutex
	// hold on to certs that we have loaded. they will get stale on admin PUK
	// rotation, and we should swap them then
	certs map[proto.FQTeam](*teamCert)

	inboxMu sync.Mutex
	// Cached inbox which persists across CLI calls
	inbox map[proto.TeamRSVP]inboxCacheRow

	// For testing
	TestHooks *TeamMinderTestHooks

	// Only one CLKR should be running at once, so
	// single flight them with this lock
	clkrMu sync.Mutex

	// team config right now contains the Max# of supported roles per team;
	// Varies per host; this one is on the current active user's host
	configMu sync.Mutex
	config   *rem.TeamConfig

	// During the fixing process (fixViaUpdate and fixWarnings),
	// we might generate some errors due to Merkle races, etc.
	// These don't have to kill the operation if they fail, as
	// they can be retried during the next load
	fixErrors []error
}

func (t *TeamMinder) ActiveUser() *UserContext {
	return t.au
}

func (t *TeamMinder) UserTMW() *TeamMembershipLoaderAndWrapper {
	t.exploreMu.Lock()
	defer t.exploreMu.Unlock()
	return t.userTMW
}

func (t *TeamMinder) activeUser(m MetaContext) (*UserContext, error) {
	au := m.G().ActiveUser()
	if au == nil {
		return nil, core.NoActiveUserError{}
	}
	return au, nil
}

func (t *TeamMinder) refreshUserTML(m MetaContext) (*TeamMembershipWrapper, error) {
	t.exploreMu.Lock()
	defer t.exploreMu.Unlock()

	// The role in user's team membership chain is the role of the device that
	// the user is on. Read-only devices won't be able to update the chain
	// if the user loses membership.
	tmlu, err := NewTMLUser(m, t.au.Info.Role)
	if err != nil {
		return nil, err
	}
	t.userTMW, err = LoadTeamMembershipReturnLoader(m, tmlu)
	if err != nil {
		return nil, err
	}

	return t.userTMW.Wrapper, nil
}

func (t *TeamMinder) loadUserTMLLocked(m MetaContext) error {

	// The role in user's team membership chain is the role of the device that
	// the user is on. Read-only devices won't be able to update the chain
	// if the user loses membership.
	tmlu, err := NewTMLUser(m, t.au.Info.Role)
	if err != nil {
		return err
	}
	t.userTMW, err = LoadTeamMembershipReturnLoader(m, tmlu)
	if err != nil {
		return err
	}

	return nil
}

func getApprovedDetails(l proto.TeamMembershipLink) (*MembershipDetails, error) {
	typ, err := l.State.GetT()
	if err != nil {
		return nil, err
	}
	switch typ {
	case proto.TeamMembershipLinkState_Requested:
		return &MembershipDetails{
			SrcRole: l.SrcRole,
		}, nil
	case proto.TeamMembershipLinkState_Approved:
		appr := l.State.Approved()
		return &MembershipDetails{
			SrcRole:  l.SrcRole,
			Approved: true,
			DstRole:  &appr.Dst.Role,
			KeyComm:  &appr.KeyComm,
		}, nil
	case proto.TeamMembershipLinkState_ApprovedAdHoc:
		// Ad-hoc membership is approved but has no key commitment (no removal key).
		aha := l.State.Approvedadhoc()
		return &MembershipDetails{
			SrcRole:  l.SrcRole,
			Approved: true,
			DstRole:  &aha.Role,
			KeyComm:  nil,
		}, nil
	default:
		return nil, nil
	}
}

func (t *TeamMinder) checkSingleTeamInMembershipChain(
	m MetaContext,
	tm rem.LocalTeamListEntry,
) (
	bool,
	*proto.FQTeam,
	error,
) {
	fqt := proto.FQTeam{Host: t.au.HostID(), Team: tm.Id}
	var key FQTeamSrcRole
	err := key.Import(fqt, tm.SrcRole)
	if err != nil {
		return false, nil, err
	}
	// chceck against preloaded userTMW
	etm, ok := t.userTMW.Wrapper.Map[key]
	if !ok {
		return false, &fqt, nil
	}
	appr, err := getApprovedDetails(etm)
	if err != nil {
		return false, nil, err
	}
	if appr == nil || !appr.Approved {
		return false, &fqt, nil
	}
	eq, err := appr.SrcRole.Eq(tm.SrcRole)
	if err != nil {
		return false, nil, err
	}
	return eq, &fqt, nil
}

type TeamRecord struct {
	sync.Mutex
	tw     *TeamWrapper
	Tmw    *TeamMembershipWrapper
	Time   time.Time
	ldr    *TeamLoader
	mldr   *TeamMembershipLoader
	member CryptoPartier // The group or user that is controlling this team as admin

	// offlineAt, when set, marks a stopgap record built while the server was
	// unreachable (directLoadTeam over the verified snapshot): tw and ldr are
	// live, but Tmw, mldr, and member are absent. Such a record is replaced
	// by a full exploration at the next refresh once connectivity returns.
	//
	// INVARIANT: every read and write of this field uses m.G().Now(), never
	// time.Now(). The freshness window compares the two, so a wall-clock stamp
	// against an injectable comparison clock computes a nonsense (often
	// negative) age under SetClock and pins the stopgap forever. Both stamp
	// sites and the comparison must stay on the one injectable clock.
	offlineAt time.Time
}

func (t *TeamRecord) Tw() *TeamWrapper {
	t.Lock()
	defer t.Unlock()
	return t.tw
}

func (t *TeamRecord) IndexRange() core.RationalRange {
	t.Lock()
	defer t.Unlock()
	return t.tw.IndexRange()
}

func (t *TeamRecord) IndexRangeWithOverride(m MetaContext) core.RationalRange {
	t.Lock()
	defer t.Unlock()
	tmp := m.G().Cfg().FakeTeamIndexRangeFor(t.tw.prot.Fqt)
	if tmp != nil {
		return *tmp
	}
	return t.tw.IndexRange()
}

func (t *TeamRecord) FQT() proto.FQTeam {
	return t.Tw().prot.Fqt
}

func (t *TeamRecord) Member() CryptoPartier {
	t.Lock()
	defer t.Unlock()
	return t.member
}

// MemberLoadLevel is how much detail a team load fetches per roster member.
// Levels are strictly ordered -- each includes everything below it -- so
// "does this loader satisfy that request?" is just >=.
type MemberLoadLevel int

const (
	// MemberLoadNone loads the roster only: uids, roles, no names.
	MemberLoadNone MemberLoadLevel = iota
	// MemberLoadNames adds display names, served from the global
	// UsernameLoader cache; misses load the user chain once and fill it.
	MemberLoadNames
	// MemberLoadFull loads every member's full user chain from the server,
	// bypassing the username cache and its singleflight. Only ask for this
	// if you need per-member chain data (device counts, keys).
	MemberLoadFull
)

type LoadTeamOpts struct {
	// Members is the per-member detail level for this load; see
	// MemberLoadLevel. The zero value loads no member detail.
	Members   MemberLoadLevel
	Refresh   bool
	NoUpdates bool
}

// nextMemberLoad decides the level a reloading TeamRecord's loader runs at,
// given what it ran at before and what this caller asked for. Full is
// expensive and must be requested per-load -- if it stuck, one CLKR sweep
// (which loads Full) would silently put every team it visited back on the
// N-chain-fetches-per-listing plan. Names, once requested or implied by an
// ad-hoc team (which is *named* by its member list), persists as a floor:
// it's username-cache-cheap, and consumers may later render names off the
// shared record, so a lesser load must not blank them.
func nextMemberLoad(prev, req MemberLoadLevel, adhoc bool) MemberLoadLevel {
	ret := req
	if ret < MemberLoadNames && (prev >= MemberLoadNames || adhoc) {
		ret = MemberLoadNames
	}
	return ret
}

func (t *TeamMinder) GetTeam(fqt proto.FQTeam) *TeamRecord {
	return t.getTeam(fqt)
}

func (t *TeamMinder) AllLoadedTeams() []*TeamRecord {
	ret := make([]*TeamRecord, 0, len(t.loadedTeams))
	t.indexMu.RLock()
	defer t.indexMu.RUnlock()
	for _, v := range t.loadedTeams {
		ret = append(ret, v)
	}
	return ret
}

func (t *TeamMinder) getTeam(fqt proto.FQTeam) *TeamRecord {
	t.indexMu.RLock()
	defer t.indexMu.RUnlock()
	return t.loadedTeams[fqt]
}

func (t *TeamMinder) loadTeamMembership(
	m MetaContext,
	fqt proto.FQTeam,
	opts LoadTeamOpts,
) (
	*TeamMembershipWrapper,
	error,
) {
	tr, err := t.getTeamWithRefresh(m, fqt, &opts)
	if err != nil {
		return nil, err
	}
	// A stopgap record built offline has no membership machinery; membership
	// needs a server round trip, so report the outage as such rather than
	// nil-dereferencing (Refresh) or silently returning a nil wrapper.
	if tr.mldr == nil || (!opts.Refresh && tr.Tmw == nil) {
		return nil, core.NewConnectError(
			"team membership needs the server; team was loaded from an offline snapshot",
			errors.New("server unreachable"))
	}
	if !opts.Refresh {
		return tr.Tmw, nil
	}
	tr.Lock()
	defer tr.Unlock()
	tmw, err := tr.mldr.Run(m)
	if err != nil {
		return nil, err
	}
	tr.Tmw = tmw
	return tmw, nil
}

func (t *TeamMinder) getTeamWithRefresh(
	m MetaContext,
	fqt proto.FQTeam,
	opts *LoadTeamOpts,
) (
	*TeamRecord,
	error,
) {
	get := func() *TeamRecord { return t.getTeam(fqt) }
	tr := get()
	// An offline-born record is a stopgap (no membership loader, no member
	// CryptoPartier); a requested refresh must try to replace it with a full
	// exploration, so a transient outage does not leave the team on the
	// stopgap record after reconnect. It survives only while the server stays
	// unreachable.
	if (tr == nil || !tr.offlineAt.IsZero()) && opts != nil && opts.Refresh {
		err := t.ExploreAndIndex(m, opts)
		switch {
		case err == nil:
			// reindex rebuilt loadedTeams with fully populated records.
			tr = get()
		case !core.IsTransportError(err):
			return nil, err
		case tr != nil:
			// Still offline; keep serving the existing stopgap record.
			m.Warnw("getTeamWithRefresh", "err", err,
				"note", "server still unreachable; keeping snapshot team record")
		default:
			// Offline with no record: a directly addressed team can still
			// come up from its verified local snapshot (the loader run under
			// directLoadTeam falls back to it). A team with no snapshot
			// keeps the original error.
			tr2, cerr := t.directLoadTeam(m, fqt)
			if cerr != nil {
				m.Warnw("getTeamWithRefresh", "stage", "offlineDirect",
					"err", cerr)
				return nil, err
			}
			m.Warnw("getTeamWithRefresh", "err", err,
				"note", "server unreachable; team served from verified snapshot")
			tr2.offlineAt = m.G().Now()
			t.indexMu.Lock()
			if t.loadedTeams == nil {
				t.loadedTeams = make(map[proto.FQTeam]*TeamRecord)
			}
			t.loadedTeams[fqt] = tr2
			t.indexMu.Unlock()
			tr = tr2
		}
	}
	if tr == nil {
		return nil, core.TeamNotFoundError{}
	}
	return tr, nil
}

func (t *TeamMinder) fillTeamnameCache(m MetaContext, tw *TeamWrapper, fqt proto.FQTeam) error {
	// Fill the teamname cache at the load site (every team load funnels
	// through here), so ID-only display paths like the RT inbox can show
	// names. An ad-hoc team has no name of its own; cache its canonical
	// member-name list ("alice,bob,charlie") -- the full list, since the cache
	// is shared across the agent's local users. Viewer-relative display
	// (dropping the viewer's own name) happens at render time.
	var nm proto.NameUtf8

	// In the case of adhoc teams, generate an adhoc name and fill the cache.
	if tw.IsAdHocTeam() {
		var err error
		nm, err = tw.AdHocDisplayName()
		if err != nil {
			return err
		}
	} else {
		nm = tw.Name()
	}
	if nm.IsZero() {
		return core.NameError("no name")
	}

	err := m.G().TeamnameLoader().Set(m, fqt, nm)
	if err != nil {
		m.Warnw("LoadTeamWithFQTeam", "stage", "teamnameCache", "fqt", fqt, "err", err)
		return err
	}
	return nil
}

// LoadTeamWithFQTeam is a high-level function that accesses the result of prior explorations,
// or a new one if the opts.Refresh flag is set to true.
func (t *TeamMinder) LoadTeamWithFQTeam(
	m MetaContext,
	fqt proto.FQTeam,
	opts LoadTeamOpts,
) (
	*TeamRecord,
	error,
) {
	tr, err := t.getTeamWithRefresh(m, fqt, &opts)
	if err != nil {
		return nil, err
	}

	tr.Lock()
	defer tr.Unlock()
	// A just-built offline record already holds the freshest state the
	// snapshot can provide; re-running its loader would only repeat the dead
	// network attempt (and its connect backoff) per call. Serve it within the
	// team-cache freshness window; past that, the run below retries the
	// network and lands back on the snapshot if still offline.
	if !tr.offlineAt.IsZero() {
		dur, terr := m.G().Cfg().TeamCacheTimeout()
		if terr == nil && m.G().Now().Sub(tr.offlineAt) < dur {
			return tr, nil
		}
		tr.offlineAt = m.G().Now()
	}

	if !opts.Refresh && tr.ldr.Arg.MemberLoad >= opts.Members {
		return tr, nil
	}

	// Ad-hoc teams always carry at least Names: such a team is *named* by its
	// member list (the explore path relies on this), and the teamname-cache
	// fill below needs the names.
	tr.ldr.Arg.MemberLoad = nextMemberLoad(
		tr.ldr.Arg.MemberLoad, opts.Members, fqt.Team.IsAdHocTeam())

	tw, err := tr.ldr.Run(m)
	if err != nil {
		return nil, err
	}
	tr.tw = tw

	_ = t.fillTeamnameCache(m, tw, fqt)

	// Keep the persisted name index current for teams loaded outside a full
	// exploration (a team just created, or one addressed directly), so their
	// names also resolve on a cold offline start.
	if fqt.Team.IsNamedTeam() {
		if names, err := tw.AllFQStrings(); err == nil {
			snap := make(map[proto.FQTeamString]proto.FQTeam, len(names))
			for _, n := range names {
				snap[n] = fqt
			}
			t.persistTeamNameLookups(m, snap)
		}
	}

	return tr, nil
}

func (w *TeamRecord) LoadArg() LoadTeamArg {
	w.Lock()
	defer w.Unlock()
	return w.ldr.Arg
}

func (w *TeamRecord) findDst() (*proto.RoleAndSeqno, error) {
	w.Lock()
	defer w.Unlock()
	return w.findDstLocked()
}

func (w *TeamRecord) findDstLocked() (*proto.RoleAndSeqno, error) {
	mrq, err := w.tw.GetMember(w.ldr.Arg.As, w.ldr.Arg.SrcRole)
	if err != nil {
		return nil, err
	}
	if mrq == nil {
		return nil, core.TeamExploreError("load as party not found in team")
	}
	return &proto.RoleAndSeqno{
		Role:  mrq.Mr.DstRole,
		Seqno: mrq.Seqno,
	}, nil
}

// actorRoleLocked is the role this record's loading party holds in the team.
func (w *TeamRecord) actorRoleLocked() (*core.RoleKey, error) {
	dst, err := w.findDstLocked()
	if err != nil {
		return nil, err
	}
	return core.ImportRole(dst.Role)
}

func (r *TeamRecord) ExportToTeamMembership() (*lcl.TeamMembership, error) {
	r.Lock()
	defer r.Unlock()

	dr, err := r.findDstLocked()
	if err != nil {
		return nil, err
	}

	ret := lcl.TeamMembership{
		Team:    r.tw.ExportToNamedFQParty(),
		DstRole: dr.Role,
		SrcRole: r.member.SrcRole(),
		Tir:     r.tw.prot.Tir,
		// Carry the verification time outward: a listing is where a person
		// sees teams, so it is where "this may be behind" has to be visible.
		// Offline, every row here comes from a snapshot nobody re-checked.
		VerifiedAt: r.tw.prot.VerifiedAt,
	}

	via := r.member.FQParty()
	if via.Party.IsTeam() {
		ret.Via = &lcl.NamedFQParty{
			Fqp: via,
		}
	}
	return &ret, nil

}

func (t *TeamMinder) postMembershipLink(
	m MetaContext,
	fqt proto.FQTeam,
	tw *TeamRecord,
) error {

	dst, err := tw.findDst()
	if err != nil {
		return err
	}

	// Ad-hoc teams have no removal key (membership is fixed at founding), so
	// there's no key commitment to compute or bind -- doing so would dereference
	// a nil removal key. Record just the dst role/seqno via the ApprovedAdHoc state.
	var details proto.TeamMembershipDetails
	if fqt.Team.IsAdHocTeam() {
		details = proto.NewTeamMembershipDetailsWithApprovedadhoc(*dst)
	} else {
		comm, err := core.ComputeKeyCommitment(tw.Tw().rk)
		if err != nil {
			return err
		}
		details = proto.NewTeamMembershipDetailsWithApproved(
			proto.TeamMembershipApprovedDetails{
				Dst:     *dst,
				KeyComm: *comm,
			},
		)
	}
	glp := proto.NewGenericLinkPayloadWithTeammembership(
		proto.TeamMembershipLink{
			Team:    fqt,
			SrcRole: tw.LoadArg().SrcRole,
			State:   details,
		},
	)

	ma, err := t.au.MerkleAgent(m)
	if err != nil {
		return err
	}
	tr, err := ma.GetLatestTreeRootFromServer(m.Ctx())
	if err != nil {
		return err
	}

	var prev *proto.LinkHash
	seqno := proto.ChainEldestSeqno

	if t.userTMW.Wrapper.Prot != nil {
		seqno = t.userTMW.Wrapper.Prot.Tail.Base.Seqno + 1
		prev = &t.userTMW.Wrapper.Prot.LastHash
	}

	glink, err := core.MakeGenericLink(
		t.au.UID().EntityID(),
		fqt.Host,
		t.au.PrivKeys.GetDevkey(),
		glp,
		seqno,
		prev,
		tr,
	)
	if err != nil {
		return err
	}

	ucli, err := t.au.UserClient(m)
	if err != nil {
		return err
	}

	err = ucli.PostGenericLink(m.Ctx(), rem.PostGenericLinkArg{
		Link:             *glink.Link,
		NextTreeLocation: *glink.NextTreeLocation,
	})

	if err != nil {
		return err
	}

	if t.TestHooks != nil && t.TestHooks.PostChainHook != nil {
		err = t.TestHooks.PostChainHook()
		if err != nil {
			return err
		}
	}

	err = t.loadUserTMLLocked(m)
	if err != nil {
		return err
	}

	return nil
}

// directLoadTeam loads the given team, using the active user, without going through the
// caching machinery of the TeamMinder. This is useful in exploration, so we don't recursively
// call into the TeamMinder under the same lock. Note that the TeamRecord returned does not
// have a valid Tmw field, since team membership isn't loaded here.
func (t *TeamMinder) directLoadTeam(m MetaContext, fqt proto.FQTeam) (*TeamRecord, error) {
	puks, err := t.au.RefreshPUKs(m)
	if err != nil {
		return nil, err
	}
	arg := LoadTeamArg{
		Team:    fqt,
		As:      t.au.FQU().FQParty(),
		SrcRole: team.UserSrcRole,
		Keys:    puks,
	}
	ldr, tw, err := LoadTeamReturnLoader(m, arg)
	if err != nil {
		return nil, err
	}
	return &TeamRecord{tw: tw, ldr: ldr, Time: time.Now()}, nil
}

func (t *TeamMinder) storeMembershipToChain(m MetaContext, fqt proto.FQTeam) error {
	tw, err := t.directLoadTeam(m, fqt)
	if err != nil {
		return err
	}
	err = t.postMembershipLink(m, fqt, tw)
	if err != nil {
		return err
	}
	return nil
}

func (t *TeamMinder) serverTrustListForUser(m MetaContext) error {

	ucli, err := t.au.UserClient(m)
	if err != nil {
		return err
	}

	tmList, err := ucli.GetTeamListServerTrust(m.Ctx())
	if err != nil {
		return err
	}

	for _, tm := range tmList {
		found, fqt, err := t.checkSingleTeamInMembershipChain(m, tm)
		if err != nil {
			m.Warnw("checkSingleTeamInMembershipChain", "err", err, "tm", tm.Id)
			return err
		}
		if !found {
			err = t.storeMembershipToChain(m, *fqt)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *TeamMinder) seedExplore(m MetaContext) error {

	err := t.loadUserTMLLocked(m)
	if err != nil {
		return err
	}

	err = t.serverTrustListForUser(m)
	if err != nil {
		return err
	}
	return nil
}

type MembershipDetails struct {
	SrcRole  proto.Role
	Approved bool // if not approved, we're in "requested" mode

	// the following two are only valid if Approved is true
	DstRole *proto.Role
	KeyComm *proto.KeyCommitment
}

type ExploreNode struct {
	Fqt     proto.FQTeam
	Tir     proto.RationalRange
	SrcRole core.RoleKey
	Member  *proto.FQTeam // If nil, then it's the user direct membership
	Details MembershipDetails
	Parent  *TeamMembershipLoaderAndWrapper
}

type ExploreWarning struct {
	Err    error
	Loader *TeamLoader
	Node   ExploreNode
}

type TeamUpdate struct {
	Loader  *TeamLoader
	MLoader *TeamMembershipLoader
	Node    ExploreNode
	Mrs     proto.MemberRoleSeqno
}

type ExploreState struct {
	// mu guards every map below during the exploration, which loads teams
	// concurrently. Callers reading the state after Explore returns
	// (reindex, the warning and update fix-ups) run single-threaded and may
	// read the maps directly. puks and StartNodes are written once before any
	// worker starts and only read afterwards.
	mu         sync.Mutex
	Teams      map[proto.FQTeam]*TeamRecord
	Visisted   map[proto.FQTeam]bool
	puks       *PUKSet
	Warnings   map[proto.FQTeam]*ExploreWarning
	Updates    map[proto.FQTeam]*TeamUpdate
	Edges      map[proto.FQTeam][]proto.FQTeam
	StartNodes []proto.FQTeam
}

// team returns the record for an already-explored team. A node's member team
// is always fully loaded before the node is discovered, so by the time a
// worker asks, the answer is present or the graph is malformed.
func (e *ExploreState) team(fqt proto.FQTeam) *TeamRecord {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.Teams[fqt]
}

func (e *ExploreState) putTeam(fqt proto.FQTeam, tr *TeamRecord) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Teams[fqt] = tr
}

func (e *ExploreState) putWarning(fqt proto.FQTeam, w *ExploreWarning) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Warnings[fqt] = w
}

func (e *ExploreState) putUpdate(fqt proto.FQTeam, u *TeamUpdate) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Updates[fqt] = u
}

// claimUnvisited marks a team visited and reports whether this caller was the
// one to claim it.
//
// The claim is per team, deliberately, even though a team can appear as two
// nodes under different src roles: team membership graphs contain cycles, and
// claiming per team is what terminates the walk. Keying it per (team, src role)
// instead lets the walk re-enter a team by a second path whose keys it does not
// hold, which fails the load with "key not found: PUK"
// (TestTeamMembershipMinderExplore covers exactly this).
//
// Claiming at discovery rather than at dequeue additionally collapses the case
// of one team discovered from two members while it sits in the queue: it is
// enqueued, and so loaded, exactly once.
func (e *ExploreState) claimUnvisited(fqt proto.FQTeam) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.Visisted[fqt] {
		return false
	}
	e.Visisted[fqt] = true
	return true
}

// setEdges records the outgoing edges of a node. Every node gets an entry even
// with no edges, so the topological sort sees the complete vertex set.
func (e *ExploreState) setEdges(from proto.FQTeam, to []proto.FQTeam) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Edges[from] = to
}

func newExploreState(puks *PUKSet) *ExploreState {
	return &ExploreState{
		Teams:    make(map[proto.FQTeam]*TeamRecord),
		Visisted: make(map[proto.FQTeam]bool),
		Warnings: make(map[proto.FQTeam]*ExploreWarning),
		Updates:  make(map[proto.FQTeam]*TeamUpdate),
		Edges:    make(map[proto.FQTeam][]proto.FQTeam),
		puks:     puks,
	}
}

// SortedTeams takes the output of an exploration and provides a topological sort of
// the team visited, from lowest index to highest index. The output is randomized, with
// sibling nodes sorted randomly. This will prevent mashing the same teams in the same order,
// since in some sense all admins will be racing to rekey the same teams. The order output
// is a reasonable order in which to rotate teams, with the simple property that if A is a member
// of B, then A will be rotated first, since often a rotation of A can trigger a rotation of B
// (but not the other way around).
func (e *ExploreState) SortedTeams() ([]proto.FQTeam, error) {
	return core.TopoTraverseOrder(e.Edges)
}

// loadTeamArg figures out the LoadTeamArg to pass to the team loader when loading
// the ExploreNode tm in the context of the ExploreState e. It returns the arg
// as well as the CryptoPartier, the party that will be doing the loading. This can
// be the user, or a team, if the user is loading the team on behalf of another team.
func (tm *TeamMinder) loadTeamArg(
	exnode ExploreNode,
	e *ExploreState,
) (
	CryptoPartier,
	*LoadTeamArg,
	error,
) {
	au := tm.au
	arg := LoadTeamArg{
		Team: exnode.Fqt,
	}
	var cp CryptoPartier
	if exnode.Member != nil {
		fqt := *exnode.Member
		srcRole := exnode.Details.SrcRole
		arg.As = exnode.Member.FQParty()
		arg.SrcRole = srcRole
		tr := e.team(*exnode.Member)
		if tr == nil {
			return nil, nil, core.TeamExploreError("team not found in exploration")
		}
		rk, err := core.ImportRole(arg.SrcRole)
		if err != nil {
			return nil, nil, err
		}

		// This can go stale if the teamwrapper is updated.
		// We'll be stuck holding onto the keys from the old team.
		// In a single CLKR session this can go stale, but it also
		// can happen if the team is updated somewhere else.
		// We use the KeyRefresher for a codepath on how to fix this
		// situation. That does a (potentially recursive!) team load
		// to fetch any new PTKs the member team has.
		arg.Keys = tr.Tw().KeyRing().KeysForRole(*rk)
		arg.KeyRefresher = tr.LoadArg().makeKeyRingRefresher()
		cp = &TeamCryptoPartier{
			Fqt:  fqt,
			Role: srcRole,
			Kr:   tr.Tw().KeyRing(),
		}
	} else {
		arg.As = au.FQU().FQParty()
		arg.SrcRole = team.UserSrcRole
		arg.Keys = e.puks
		arg.KeyRefresher = au.KeyRefresher
		cp = au
	}

	// For adhoc teams, we need the members' usernames to name the team by its
	// participant list; members already in the global UsernameLoader cache are named
	// from the cache without a user-chain load.
	if exnode.Fqt.Team.IsAdHocTeam() {
		arg.MemberLoad = MemberLoadNames
	}

	return cp, &arg, nil
}

func (t *TeamMinder) explore(
	m MetaContext,
	state *ExploreState,
	tm ExploreNode,
) (
	[]ExploreNode,
	error,
) {
	cp, arg, err := t.loadTeamArg(tm, state)
	if err != nil {
		return nil, err
	}
	ldr, tw, err := LoadTeamReturnLoader(m, *arg)
	if core.IsPermissionError(err) {
		state.putWarning(tm.Fqt, &ExploreWarning{
			Err:    err,
			Loader: ldr,
			Node:   tm,
		})
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	tmem, err := tw.GetMember(arg.As, arg.SrcRole)
	if err != nil {
		return nil, err
	}
	if tmem == nil {
		return nil, core.TeamExploreError("load as party not found in team")
	}
	dstRole := tmem.Mr.DstRole

	var doUpdate bool
	if !tm.Details.Approved {
		doUpdate = true
	} else {
		ok, err := dstRole.Eq(*tm.Details.DstRole)
		if err != nil {
			return nil, err
		}
		if !ok {
			doUpdate = true
		}
	}
	if doUpdate {
		state.putUpdate(tm.Fqt, &TeamUpdate{
			Loader: ldr,
			Node:   tm,
			Mrs:    *tmem,
		})
	}

	// Reuse the load just done rather than repeating it -- see
	// NewTMLTeamFromLoaded.
	tmlt, err := NewTMLTeamFromLoaded(m, ldr, tw, dstRole)
	if err != nil {
		return nil, err
	}
	tmemb, err := LoadTeamMembershipReturnLoader(m, tmlt)
	if err != nil {
		return nil, err
	}

	state.putTeam(tm.Fqt, &TeamRecord{
		tw:     tw,
		Tmw:    tmemb.Wrapper,
		Time:   time.Now(),
		ldr:    ldr,
		mldr:   tmemb.Loader,
		member: cp,
	})

	ret, err := tmemb.explore(&tm.Fqt)
	if err != nil {
		return nil, err
	}
	return ret, nil
}

func (t *TeamMembershipLoaderAndWrapper) explore(
	member *proto.FQTeam,
) (
	[]ExploreNode,
	error,
) {
	var queue []ExploreNode
	for fqt, val := range t.Wrapper.Map {
		details, err := getApprovedDetails(val)
		if err != nil {
			return nil, err
		}
		if details == nil {
			continue
		}
		node := ExploreNode{
			Fqt:     fqt.FQTeam,
			SrcRole: fqt.SrcRole,
			Details: *details,
			Member:  member,
			Parent:  t,
		}
		queue = append(queue, node)
	}
	return queue, nil
}

// defTeamExploreConcurrency is the default bound on how many team loads are in
// flight at once; tune it via Config.TeamExploreConcurrency (flag, env, or
// config file).
//
// The bound is global, not per host: a federated graph spanning several hosts
// shares these slots, so a slow host can hold slots that loads on other hosts
// could have used. That is deliberate for now -- the cap exists to bound what
// the client opens at once, and making it per host would let total concurrency
// grow with the number of hosts.
//
// Each load is a handful of sequential round trips that spend nearly all their
// time waiting on the server -- a device profile put 97% of ListMemberships'
// wall time inside RPCs -- so the useful width here is set by the server and
// the link, not by local CPU. Kept modest so a large team graph doesn't open a
// burst of connections against one host.
const defTeamExploreConcurrency = 8

// explorePool walks the membership graph with a pool of concurrent team loads.
// A node's member team is what supplies the keys to load it (loadTeamArg), and
// a node is only ever discovered from its member's membership chain, after the
// member's TeamRecord is stored -- so any node in the queue is immediately
// loadable, and discovery-before-load is the only ordering the walk needs.
//
// The loop below is the sole owner of the queue: it keeps up to
// TeamExploreConcurrency loads outstanding, popping the front of the queue to
// launch each one and pushing a finished load's newly discovered children onto
// the back. A slow team therefore delays only its own children; every other
// branch of the graph keeps flowing past it.
//
// The walk was strictly sequential, which made its cost the sum of every
// team's round trips rather than the depth of the graph.
func (t *TeamMinder) explorePool(
	m MetaContext,
	state *ExploreState,
	queue []ExploreNode,
) error {
	// Every seed is explored, even two naming the same team under different
	// src roles: the sequential walk only ever skipped nodes whose team it had
	// already dequeued, and the seeds all predate any dequeue.
	for _, n := range queue {
		state.claimUnvisited(n.Fqt)
	}

	type exploreResult struct {
		node  ExploreNode
		found []ExploreNode
		err   error
	}

	var (
		results     = make(chan exploreResult)
		outstanding = 0
		firstErr    error
		concurrency = int(m.G().Cfg().TeamExploreConcurrency())
	)

	for outstanding > 0 || (firstErr == nil && len(queue) > 0) {
		for firstErr == nil && outstanding < concurrency && len(queue) > 0 {
			node := queue[0]
			queue = queue[1:]
			outstanding++
			go func(node ExploreNode) {
				found, err := t.explore(m, state, node)
				results <- exploreResult{node: node, found: found, err: err}
			}(node)
		}

		// At least one load is outstanding here: either we entered the
		// iteration with one, or the dispatch loop above just launched one.
		res := <-results
		outstanding--
		if res.err != nil {
			// Stop dispatching and drain the in-flight loads. A failed walk
			// leaves the state partial, same as the sequential walk abandoning
			// its queue mid-way; the caller discards it either way.
			if firstErr == nil {
				firstErr = res.err
			}
			continue
		}

		// Record the node even with no outgoing edges, so the topological
		// sort sees every vertex.
		edges := make([]proto.FQTeam, 0, len(res.found))
		for _, f := range res.found {
			// The edge graph is the inverse of team membership: an edge A->B
			// means A is a member of B, so a CLKR rotates A first and lets
			// that force B's rotation.
			edges = append(edges, f.Fqt)
			if state.claimUnvisited(f.Fqt) {
				queue = append(queue, f)
			}
		}
		state.setEdges(res.node.Fqt, edges)
	}
	return firstErr
}

func (t *TeamMinder) Explore(
	m MetaContext,
	opts *LoadTeamOpts,
) (
	*ExploreState,
	error,
) {

	// For now, let's single-flight all explorations. This guards
	// access to t.UserTWM, which is the seed of the exploration.
	t.exploreMu.Lock()
	defer t.exploreMu.Unlock()

	err := t.seedExplore(m)
	if err != nil {
		return nil, err
	}

	puks, err := t.au.RefreshPUKs(m)
	if err != nil {
		return nil, err
	}
	state := newExploreState(puks)

	// Seed the BFS with the user's local teams. The user is an owner
	// for this chain, so can modify it.
	queue, err := t.userTMW.explore(nil)
	if err != nil {
		return nil, err
	}

	// Write down the start nodes for doing a topological sort in the case
	// of a CLKR. Note these start nodes need to be sorted by team index range,
	// and we can't do that until later, after we've loaded the corresponding teams.
	for _, tm := range queue {
		state.StartNodes = append(state.StartNodes, tm.Fqt)
	}

	err = t.explorePool(m, state, queue)
	if err != nil {
		return nil, err
	}

	// Early-out before updates if we have the NoUpdates flag set
	if opts != nil && opts.NoUpdates {
		return state, nil
	}

	for _, w := range state.Warnings {
		err := t.fixExploreWarning(m, state, w)
		if err != nil {
			t.nonFatalError(m, err)
		}
	}

	for _, u := range state.Updates {
		err := t.fixViaUpdate(m, state, u)
		if err != nil {
			t.nonFatalError(m, err)
		}
	}

	return state, nil
}

func (t *TeamMinder) nonFatalError(m MetaContext, err error) {
	if err == nil {
		return
	}
	t.fixErrors = append(t.fixErrors, err)
	m.Warnw("TeamMinder.nonFatalError", "err", err)
}

func (t *TeamMinder) FixErrors() []error {
	return t.fixErrors
}

func (t *TeamMinder) fixViaUpdate(
	m MetaContext,
	state *ExploreState,
	u *TeamUpdate,
) error {
	role := u.Node.Parent.Wrapper.RoleInChain
	adm, err := role.IsAdminOrAbove()
	if err != nil {
		return err
	}
	if !adm {
		m.Warnw("TeamMinder.fixViaUpdate", "skip", "non-admin", "role", role)
		return nil
	}
	if !u.Node.Details.Approved {
		m.Warnw("TeamMinder.fixViaUpdate", "skip", "not-approved", "role", role)
		return nil
	}

	larg := u.Loader.Arg

	typ, err := u.Mrs.Mr.Member.Keys.GetT()
	if err != nil {
		return err
	}
	if typ != proto.MemberKeysType_Team {
		return core.InternalError("expected team keys")
	}
	comm := u.Mrs.Mr.Member.Keys.Team().Trkc
	if comm == nil {
		return core.InternalError("expected team removal key commitment")
	}
	err = u.Node.Parent.Loader.PostApprovedMembership(
		m,
		larg.Team,
		larg.As,
		larg.SrcRole,
		proto.RoleAndSeqno{
			Role:  u.Mrs.Mr.DstRole,
			Seqno: u.Mrs.Seqno,
		},
		*comm,
	)
	if err != nil {
		return err
	}
	return nil
}

func (t *TeamMinder) fixExploreWarning(
	m MetaContext,
	state *ExploreState,
	w *ExploreWarning,
) error {
	if !core.IsPermissionError(w.Err) {
		m.Warnw("TeamMinder.fixExploreWarning", "skip", "non-permission-error", "err", w.Err)
		return nil
	}
	role := w.Node.Parent.Wrapper.RoleInChain
	adm, err := role.IsAdminOrAbove()
	if err != nil {
		return err
	}
	if !adm {
		m.Warnw("TeamMinder.fixExploreWarning", "skip", "non-admin", "role", role)
		return nil
	}
	if !w.Node.Details.Approved {
		m.Warnw("TeamMinder.fixExploreWarning", "skip", "not-approved", "role", role)
		return nil
	}
	if w.Node.Fqt.Team.IsAdHocTeam() {
		// Ad-hoc teams are immutable: members can never be removed, so there's
		// nothing to reconcile. VerifyRemoval would refuse anyway; skip so its
		// guard error doesn't fail the whole explore.
		m.Warnw("TeamMinder.fixExploreWarning", "skip", "adhoc-immutable", "team", w.Node.Fqt.Team)
		return nil
	}
	err = w.Loader.VerifyRemoval(m, w.Node.Details.KeyComm)
	if err != nil {
		return err
	}

	larg := w.Loader.Arg
	err = w.Node.Parent.Loader.RemoveMembership(m, larg.Team, larg.As, larg.SrcRole)
	if err != nil {
		return err
	}
	return nil
}

func (t *TeamMinder) reindex(state *ExploreState) error {
	t.indexMu.Lock()
	defer t.indexMu.Unlock()

	t.loadedTeams = make(map[proto.FQTeam]*TeamRecord)
	t.teamIndex = make(map[proto.FQTeamString]proto.FQTeam)
	t.adhHocTeamIndex = make(map[proto.FQAdHocTeamString]proto.FQTeam)
	t.lastIndex = time.Now()

	for fqt, tr := range state.Teams {
		t.loadedTeams[fqt] = tr

		switch {
		case fqt.Team.IsNamedTeam():
			names, err := tr.Tw().AllFQStrings()
			if err != nil {
				return err
			}
			for _, n := range names {
				t.teamIndex[n] = fqt
			}

		case fqt.Team.IsAdHocTeam():
			adhHocNames, err := tr.Tw().AllFQAdHocTeamStrings()
			if err != nil {
				return err
			}
			for _, n := range adhHocNames {
				t.adhHocTeamIndex[n] = fqt
			}
		}
	}
	return nil
}

func NewTeamMinder(u *UserContext) *TeamMinder {
	return &TeamMinder{au: u}
}

func (t *TeamMinder) ExploreAndIndex(m MetaContext, opts *LoadTeamOpts) error {
	state, err := t.Explore(m, opts)
	if err != nil {
		return err
	}
	return t.indexExplored(m, state)
}

// indexExplored makes state the minder's loaded teams and name index, and
// mirrors the names into the soft DB for offline cold start.
func (t *TeamMinder) indexExplored(m MetaContext, state *ExploreState) error {
	err := t.reindex(state)
	if err != nil {
		return err
	}
	t.persistTeamIndex(m)
	return nil
}

// persistTeamIndex mirrors the freshly rebuilt in-memory name index into the
// soft DB (best-effort), so every name it can resolve today keeps resolving
// on a cold start with no network.
func (t *TeamMinder) persistTeamIndex(m MetaContext) {
	t.indexMu.RLock()
	snap := make(map[proto.FQTeamString]proto.FQTeam, len(t.teamIndex))
	for i, fqt := range t.teamIndex {
		snap[i] = fqt
	}
	t.indexMu.RUnlock()
	t.persistTeamNameLookups(m, snap)
}

func (t *TeamMinder) PopulateTeamName(p *lcl.NamedFQParty) error {
	if p == nil {
		return nil
	}
	fqt := p.Fqp.FQTeam()
	if fqt == nil {
		return nil
	}
	t.indexMu.RLock()
	defer t.indexMu.RUnlock()
	tr, ok := t.loadedTeams[*fqt]
	if !ok {
		return core.TeamNotFoundError{}
	}
	p.Host = tr.tw.Hostname()
	p.Name = tr.tw.Name()
	return nil
}

func (t *TeamMinder) resolveTeam(m MetaContext, arg lcl.ConfigTeam) (*proto.FQTeam, error) {

	typ, err := arg.GetT()
	if err != nil {
		return nil, err
	}
	switch typ {
	case lcl.ConfigTeamType_None:
		return nil, core.InternalError("no team to resolve by in TeamMinder.resolveTeam")
	case lcl.ConfigTeamType_Named:
		return t.resolveTeamNamed(m, arg.Named())
	case lcl.ConfigTeamType_AdHoc:
		return t.resolveTeamAdHoc(m, arg.Adhoc())
	default:
		return nil, core.InternalError("unexpected team type in TeamMinder.resolveTeam")
	}
}

// teamNameLookupKey is the persisted-index key for one of a team's fully
// qualified name strings. The "n:" prefix keeps named-team keys disjoint from
// any future ad-hoc persistence under the same DataType.
func teamNameLookupKey(i proto.FQTeamString) string {
	return "n:" + string(i)
}

// persistTeamNameLookups writes name -> FQTeam rows to the soft DB in one
// transaction, so previously resolved team names keep resolving on a cold
// start with no network. Derived, self-healing state: every online
// resolution rewrites it. An in-memory memo skips rows already persisted
// with the same value this process, since explorations re-derive the same
// names run after run.
func (t *TeamMinder) persistTeamNameLookups(
	m MetaContext,
	names map[proto.FQTeamString]proto.FQTeam,
) {
	scope := t.au.FQU()
	var args []PutArg
	wrote := make(map[proto.FQTeamString]proto.FQTeam, len(names))
	t.indexMu.RLock()
	for i, fqt := range names {
		if prev, ok := t.persistedNames[i]; ok && prev.Eq(fqt) {
			continue
		}
		wrote[i] = fqt
		val := fqt
		args = append(args, PutArg{
			Scope: &scope,
			Typ:   lcl.DataType_TeamNameLookup,
			Key:   teamNameLookupKey(i),
			Val:   &val,
		})
	}
	t.indexMu.RUnlock()
	if len(args) == 0 {
		return
	}
	err := m.DbPutTx(DbTypeSoft, args)
	if err != nil {
		// Leave the memo alone: recording these as persisted before the write
		// lands would make one transient failure permanent, since every later
		// call would skip exactly the rows that never made it to disk, and
		// offline name resolution would quietly stop working for them.
		m.Warnw("persistTeamNameLookups", "err", err)
		return
	}
	t.indexMu.Lock()
	if t.persistedNames == nil {
		t.persistedNames = make(map[proto.FQTeamString]proto.FQTeam, len(wrote))
	}
	for i, fqt := range wrote {
		t.persistedNames[i] = fqt
	}
	t.indexMu.Unlock()
}

func (t *TeamMinder) lookupTeamNameFromDB(
	m MetaContext,
	i proto.FQTeamString,
) *proto.FQTeam {
	var ret proto.FQTeam
	scope := t.au.FQU()
	_, err := m.DbGet(&ret, DbTypeSoft, &scope,
		lcl.DataType_TeamNameLookup, teamNameLookupKey(i))
	if err != nil {
		// A missing row is the ordinary answer: this name was never resolved
		// on this device. Anything else is a local fault, and saying nothing
		// about it would let a broken database read to the user as "the
		// server is unreachable", which is the wrong thing to go and fix.
		if !errors.Is(err, core.RowNotFoundError{}) {
			m.Warnw("lookupTeamNameFromDB", "err", err, "name", i)
		}
		return nil
	}
	return &ret
}

// cachedTeamClaimsName reports whether fqt's cached chain snapshot -- the same
// verified snapshot the offline loader is about to serve from -- still records
// the name that resolved to it.
//
// The persisted index is written through but never deleted, so a row outlives
// whatever made it. Today that is harmless: teams cannot be renamed, and
// server/shared/name.go refuses to reuse a dead name ("for now we are not
// allowing the reuse of dead names"), so a name binds to one team for good.
// Both of those are documented as changeable -- names carry a reuse_id and a
// death time precisely so reuse can be switched on later -- and on the day it
// is, every stale row here becomes a name that resolves to the team that used
// to hold it. Offline that is not merely stale: the caller goes on to seal a
// message with the resolved team's cached PTKs, so a message meant for one
// audience would be encrypted for another. Checking the snapshot keeps
// resolution and sealing consistent no matter which way that policy goes.
//
// Only a positive mismatch rejects. When the snapshot cannot be read the
// resolution stands: there are no cached PTKs to seal with either, so the
// downstream load fails on its own, and a missing snapshot must not turn into a
// silent name-resolution failure.
func (t *TeamMinder) cachedTeamClaimsName(
	m MetaContext,
	fqt proto.FQTeam,
	want proto.FQTeamString,
) bool {
	// Load the team exactly the way the offline path is about to, rather than
	// reading the snapshot under a reconstructed key: the loader arg is hashed
	// into that key, so any drift here would silently fail open.
	//
	// This does cost a second snapshot decode and unbox -- directLoadTeam
	// deliberately bypasses the minder's record cache, so the caller's own
	// load repeats the work. That is the price of checking against the very
	// thing the caller will use rather than against a key we rebuilt, and it
	// is paid only on the offline path, only for name-addressed teams.
	//
	// Failing open is safe -- with no loadable snapshot there are no cached
	// PTKs to seal with, so the load the caller is about to attempt fails on
	// its own -- but it is not free: a guard that has quietly stopped guarding
	// (a key-shape drift, a snapshot that never lands) looks exactly like one
	// with nothing to complain about. Say so, so the two can be told apart.
	tr, err := t.directLoadTeam(m, fqt)
	if err != nil || tr == nil {
		m.Warnw("cachedTeamClaimsName", "stage", "load",
			"note", "cannot corroborate name against a snapshot; allowing",
			"name", want, "err", err)
		return true
	}
	names, err := tr.Tw().AllFQStrings()
	if err != nil {
		m.Warnw("cachedTeamClaimsName", "stage", "names",
			"note", "cannot corroborate name against a snapshot; allowing",
			"name", want, "err", err)
		return true
	}
	// AllFQStrings is what wrote the index keys, so comparing whole strings
	// covers both the hostname and host-ID spellings without restating either.
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

func (t *TeamMinder) fromParsedHostname(
	arg *proto.ParsedHostname,
) (
	*proto.HostID,
	proto.TCPAddr,
	error,
) {

	var hostID *proto.HostID
	var hn proto.TCPAddr

	if arg == nil {
		tmp := t.au.HostID()
		hostID = &tmp
	} else {
		isHostName, err := arg.GetS()
		if err != nil {
			return nil, "", err
		}
		if !isHostName {
			tmp := arg.False()
			hostID = &tmp
		} else {
			hn = arg.True()
		}
	}
	return hostID, hn, nil
}

func (t *TeamMinder) namesToAdhHocCanonicalString(
	names []proto.NameUtf8,
) (
	proto.AdHocTeamString,
	error,
) {
	return team.NamesToAdhHocCanonicalString(names, t.au.Info.Username.NameUtf8)
}

func (t *TeamMinder) uidsToAdhHocCanonicalString(
	uids []proto.UID,
) (
	proto.AdHocTeamString,
	error,
) {
	return team.UIDsToAdhHocCanonicalString(uids, t.au.Info.Fqu.Uid)
}

func (t *TeamMinder) resolveTeamAdHoc(m MetaContext, arg proto.FQAdHocTeamParsed) (*proto.FQTeam, error) {
	var p1 string
	var p0 proto.AdHocTeamString

	typ, err := arg.Team.GetT()
	if err != nil {
		return nil, err
	}

	switch typ {
	case proto.AdHocParseType_Id:
		tmp := arg.Team.Id()
		switch tmp.Type() {
		case proto.EntityType_AdHocTeam:
			aht, err := tmp.ToTeamID()
			if err != nil {
				return nil, err
			}
			// Handle this case as we would a named team; everything else is through
			// different data structures
			return t.resolveTeamNamed(
				m,
				proto.FQTeamParsed{
					Team: proto.NewParsedTeamWithFalse(aht),
					Host: arg.Host,
				},
			)
		case proto.EntityType_AdHocTeamMashed:
			ahtm, err := tmp.ToAdHocTeamMashedID()
			if err != nil {
				return nil, err
			}
			tmp, err := ahtm.EntityID().StringErr()
			if err != nil {
				return nil, err
			}
			p0 = proto.AdHocTeamString(tmp)
		}
	case proto.AdHocParseType_Names:
		names := arg.Team.Names()
		s, err := t.namesToAdhHocCanonicalString(names)
		if err != nil {
			return nil, err
		}
		p0 = s
	case proto.AdHocParseType_Ids:
		uids := arg.Team.Ids()
		s, err := t.uidsToAdhHocCanonicalString(uids)
		if err != nil {
			return nil, err
		}
		p0 = s
	}

	hostID, hn, err := t.fromParsedHostname(arg.Host)
	if err != nil {
		return nil, err
	}
	switch {
	case hostID != nil:
		p1, err = hostID.StringErr()
		if err != nil {
			return nil, err
		}
	case !hn.IsZero():
		p1 = hn.String()
	default:
		return nil, core.InternalError("unexpected nil host")
	}
	idx := proto.FQAdHocTeamString(p0.String() + "@" + p1)
	t.indexMu.RLock()
	defer t.indexMu.RUnlock()

	if t.adhHocTeamIndex == nil {
		return nil, nil
	}

	fqt, ok := t.adhHocTeamIndex[idx]
	if !ok {
		return nil, nil
	}
	return &fqt, nil
}

func (t *TeamMinder) resolveTeamNamed(m MetaContext, arg proto.FQTeamParsed) (*proto.FQTeam, error) {

	hostID, _, err := t.fromParsedHostname(arg.Host)
	if err != nil {
		return nil, err
	}

	var teamID *proto.TeamID
	isTeamName, err := arg.Team.GetS()
	if err != nil {
		return nil, nil
	}
	if !isTeamName {
		tmp := arg.Team.False()
		teamID = &tmp
	}

	if teamID != nil && hostID != nil {
		return &proto.FQTeam{Host: *hostID, Team: *teamID}, nil
	}

	t.indexMu.RLock()
	defer t.indexMu.RUnlock()

	if t.teamIndex == nil {
		return nil, nil
	}

	var h string
	switch {
	case hostID != nil:
		h, err = hostID.StringErr()
	case arg.Host != nil:
		h, err = arg.Host.StringErr()
	default:
		err = core.InternalError("unexpected nil host")
	}
	if err != nil {
		return nil, err
	}

	tm, err := arg.Team.StringErr()
	if err != nil {
		return nil, err
	}
	ntm, err := core.NormalizeName(proto.NameUtf8(tm))
	if err != nil {
		return nil, err
	}
	i := proto.FQTeamString(ntm.String() + "@" + h)

	fqt, ok := t.teamIndex[i]
	if !ok {
		return nil, nil
	}

	return &fqt, nil
}

// resolveTeamNamedFromDB answers a name lookup from the persisted index, for
// use ONLY when exploration is impossible (server unreachable): consulting it
// while online would short-circuit the exploration that gives the
// authoritative answer, serving stale rows (they are written through but
// never deleted) and leaving loadedTeams unpopulated for non-refresh callers.
// Offline, a stale answer carries the same verified-but-possibly-behind
// semantics as every other snapshot.
func (t *TeamMinder) resolveTeamNamedFromDB(
	m MetaContext,
	arg lcl.ConfigTeam,
) *proto.FQTeam {
	typ, err := arg.GetT()
	if err != nil || typ != lcl.ConfigTeamType_Named {
		return nil
	}
	named := arg.Named()
	hostID, _, err := t.fromParsedHostname(named.Host)
	if err != nil {
		return nil
	}
	isTeamName, err := named.Team.GetS()
	if err != nil {
		return nil
	}
	if !isTeamName {
		tmp := named.Team.False()
		if hostID == nil {
			return nil
		}
		return &proto.FQTeam{Host: *hostID, Team: tmp}
	}
	var h string
	switch {
	case hostID != nil:
		h, err = hostID.StringErr()
	case named.Host != nil:
		h, err = named.Host.StringErr()
	default:
		return nil
	}
	if err != nil {
		return nil
	}
	tm, err := named.Team.StringErr()
	if err != nil {
		return nil
	}
	ntm, err := core.NormalizeName(proto.NameUtf8(tm))
	if err != nil {
		return nil
	}
	want := proto.FQTeamString(ntm.String() + "@" + h)
	fqt := t.lookupTeamNameFromDB(m, want)
	if fqt == nil {
		return nil
	}
	if !t.cachedTeamClaimsName(m, *fqt, want) {
		m.Warnw("resolveTeamNamedFromDB",
			"note", "persisted name row contradicts the team's cached snapshot; refusing to resolve",
			"name", ntm.String())
		return nil
	}
	return fqt
}

func (t *TeamMinder) Resolve(m MetaContext, arg proto.FQTeamParsed) (*proto.FQTeam, error) {
	return t.resolveTeam(m, team.WrapNamed(arg))
}

func (t *TeamMinder) ResolveAndReindex(
	m MetaContext,
	arg lcl.ConfigTeam,
	opts *LoadTeamOpts,
) (
	*proto.FQTeam,
	error,
) {
	fqt, err := t.resolveTeam(m, arg)
	if err != nil {
		return nil, err
	}
	if fqt != nil {
		return fqt, nil
	}
	err = t.ExploreAndIndex(m, opts)
	if err != nil {
		// Offline: exploration needs the server, but a previously resolved
		// name can still resolve from the persisted index; the team itself
		// then comes up from its verified snapshot downstream.
		if core.IsTransportError(err) {
			if hit := t.resolveTeamNamedFromDB(m, arg); hit != nil {
				m.Warnw("ResolveAndReindex", "err", err,
					"note", "server unreachable; name resolved from persisted index")
				return hit, nil
			}
		}
		return nil, err
	}
	fqt, err = t.resolveTeam(m, arg)
	if err != nil {
		return nil, err
	}
	if fqt == nil {
		return nil, core.TeamNotFoundError{}
	}
	return fqt, nil
}

func (t *TeamMinder) LoadTeam(
	m MetaContext,
	arg lcl.ConfigTeam,
	opts LoadTeamOpts,
) (
	*TeamWrapper,
	error,
) {
	fqt, err := t.ResolveAndReindex(m, arg, &opts)
	if err != nil {
		return nil, err
	}
	if fqt == nil {
		return nil, core.TeamNotFoundError{}
	}
	tm, err := t.LoadTeamWithFQTeam(m, *fqt, opts)
	if err != nil {
		return nil, err
	}
	return tm.Tw(), nil
}

func (t *TeamMinder) withLoadedTeam(
	m MetaContext,
	arg proto.FQTeamParsed,
	opts LoadTeamOpts,
	f func(m MetaContext, tm *TeamRecord) error,
) error {
	fqt, err := t.ResolveAndReindex(m, team.WrapNamed(arg), &opts)
	if err != nil {
		return err
	}
	if fqt == nil {
		return core.TeamNotFoundError{}
	}
	tm, err := t.LoadTeamWithFQTeam(m, *fqt, opts)
	if err != nil {
		return err
	}
	return f(m, tm)
}

func (t *TeamMinder) withLoadedTeamAndAdminToken(
	m MetaContext,
	arg proto.FQTeamParsed,
	opts LoadTeamOpts,
	f func(m MetaContext, tr *TeamRecord, token *rem.TeamBearerToken) error,
) error {
	fqt, err := t.ResolveAndReindex(m, team.WrapNamed(arg), &opts)
	if err != nil {
		return err
	}
	if fqt == nil {
		return core.TeamNotFoundError{}
	}
	tm, tok, err := t.loadTeamAndAdminToken(m, *fqt, opts)
	if err != nil {
		return err
	}
	return f(m, tm, tok)
}

func (t *TeamMinder) ListTeamRoster(
	m MetaContext,
	arg proto.FQTeamParsed,
) (
	*lcl.TeamRoster,
	error,
) {
	var ret *lcl.TeamRoster
	err := t.withLoadedTeam(
		m,
		arg,
		// Names, not full member loads: the roster shows usernames and roles,
		// none of which needs a member's user chain. MemberLoadFull used to be
		// requested here, which re-fetched every member's chain from the server
		// on every call -- with Refresh defeating the memo, a roster of N
		// members cost N chain loads each time the screen asked for it.
		LoadTeamOpts{Members: MemberLoadNames, Refresh: true},
		func(m MetaContext, tm *TeamRecord) error {
			tmp, err := tm.Tw().ExportToRoster()
			if err != nil {
				return err
			}
			ret = tmp
			return nil
		},
	)
	return ret, err
}

func (t *TeamMinder) Create(
	m MetaContext,
	nm proto.NameUtf8,
) (
	*proto.TeamID,
	error,
) {
	creator := TeamCreator{
		tm: t,
		nm: nm,
	}
	err := creator.Run(m)
	if err != nil {
		return nil, err
	}
	return creator.TeamID(), nil
}

func (t *TeamMinder) CreateAdHoc(
	m MetaContext,
	otherFoundingMembers []lcl.FQPartyParsedAndRole,
) (
	*proto.TeamID,
	error,
) {
	creator := TeamCreator{
		tm:    t,
		membs: otherFoundingMembers,
	}
	err := creator.Run(m)
	if err != nil {
		return nil, err
	}
	return creator.TeamID(), nil
}

// makeKeyRingRefesher returns a function that is used to reload the team with the same args,
// and to refresh keys for that team. It can't call back into TeamMinder as that can deadlock
// it, so it does a raw and direct team load. Should usually be a noop but in the case of CLKR,
// can maybe put the PTK one generation forward, allowing parent teams to be editted.
func (arg LoadTeamArg) makeKeyRingRefresher() func(m MetaContext) (SharedKeySequence, error) {
	return func(m MetaContext) (SharedKeySequence, error) {
		m.Infow("LoadTeamArg.Refresh", "team", arg.Team, "srcRole", arg.SrcRole)
		wr, err := LoadTeam(m, arg)
		if err != nil {
			return nil, err
		}
		rk, err := core.ImportRole(arg.SrcRole)
		if err != nil {
			return nil, err
		}
		ret := wr.KeyRing().KeysForRole(*rk)
		if ret == nil {
			return nil, nil
		}
		return ret, nil
	}
}

func (t *TeamMinder) ListMemberships(
	m MetaContext,
	opts *LoadTeamOpts,
) (
	*lcl.ListMembershipsRes,
	error,
) {
	var ret lcl.ListMembershipsRes
	err := t.ExploreAndIndex(m, opts)
	if err != nil {
		return nil, err
	}
	all := t.AllLoadedTeams()

	for _, team := range all {

		tmp, err := team.ExportToTeamMembership()
		if err != nil {
			return nil, err
		}

		err = t.PopulateTeamName(tmp.Via)
		if err != nil {
			return nil, err
		}

		ret.Teams = append(ret.Teams, *tmp)
	}

	cmp := func(m1, m2 lcl.TeamMembership) int {
		if m1.Via == nil && m1.Via != nil {
			return -1
		}
		if m1.Via != nil && m1.Via == nil {
			return 1
		}
		isLocal := func(m lcl.TeamMembership) bool {
			return m.Team.Fqp.Host.Eq(t.au.HostID())
		}
		m1IsLocal := isLocal(m1)
		m2IsLocal := isLocal(m2)
		if m1IsLocal && !m2IsLocal {
			return -1
		}
		if !m1IsLocal && m2IsLocal {
			return 1
		}
		cmp := strings.Compare(m1.Team.Host.String(), m2.Team.Host.String())
		if cmp != 0 {
			return cmp
		}
		cmp = strings.Compare(m1.Team.Name.String(), m2.Team.Name.String())
		return cmp
	}
	ret.HomeHost = t.au.HostID()

	slices.SortFunc(ret.Teams, cmp)

	return &ret, nil
}

func (t *TeamMinder) loadConfig(
	m MetaContext,
	cli *rem.TeamAdminClient,
) (
	*rem.TeamConfig,
	error,
) {
	t.configMu.Lock()
	defer t.configMu.Unlock()

	if t.config != nil {
		tmp := *t.config
		return &tmp, nil
	}
	if cli == nil {
		var err error
		cli, err = t.au.TeamAdminClient(m)
		if err != nil {
			return nil, err
		}
	}
	cfg, err := cli.GetTeamConfig(m.Ctx())
	if err != nil {
		return nil, err
	}
	t.config = &cfg
	tmp := cfg
	return &tmp, nil
}

func (t *TeamMinder) DumpMembershipChain(
	m MetaContext,
) (
	lcl.TeamMembershipChainList,
	error,
) {
	err := t.loadUserTMLLocked(m)
	if err != nil {
		return nil, err
	}
	wr := t.userTMW.Wrapper
	if wr == nil {
		return nil, nil
	}
	var ret lcl.TeamMembershipChainList
	for _, v := range wr.Map {
		typ, err := v.State.GetT()
		if err != nil {
			return nil, err
		}
		var dst proto.RoleAndSeqno
		switch typ {
		case proto.TeamMembershipLinkState_Approved:
			dst = v.State.Approved().Dst
		case proto.TeamMembershipLinkState_ApprovedAdHoc:
			dst = v.State.Approvedadhoc()
		default:
			continue
		}
		link := lcl.TeamMembershipChainTeam{
			Team:    v.Team,
			SrcRole: v.SrcRole,
			DstRole: dst.Role,
			Seqno:   dst.Seqno,
		}
		ret = append(ret, link)
	}
	return ret, nil
}

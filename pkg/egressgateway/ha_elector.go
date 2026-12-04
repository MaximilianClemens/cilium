// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package egressgateway

import (
	"context"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"

	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/time"
)

const (
	// haReleaseTimeout is the maximum amount of time spent releasing a lease.
	haReleaseTimeout = 5 * time.Second

	// haDeferredHolder stands for the holder of a lease which is not held by
	// anyone, as seen by a node which defers its acquisition.
	haDeferredHolder = "(deferred)"
)

// haElector takes part in the election of the active node of a group of
// highly available gateways on behalf of the local node.
//
// The fields below the mutex comment are protected by the mutex of the
// Manager.
type haElector struct {
	ha        *haManager
	group     string
	leaseName string
	identity  string

	ctx    context.Context
	cancel context.CancelFunc

	// done is closed once the election has stopped and the lease has been
	// released.
	done chan struct{}

	// previous is closed once the previous election for the same lease has
	// released it.
	previous <-chan struct{}

	// Protected by the mutex of the Manager:

	// current is the ongoing attempt to acquire and hold the lease.
	current *haElectorRun

	// leading is true while the local node is the active gateway.
	leading bool

	// held is true if the lease may be held by the local node, in which case
	// it has to be released when the election stops.
	held bool

	// renewStart is the time at which the last successful acquisition or
	// renewal of the lease has been started. The local node is guaranteed to
	// hold the lease until the lease duration after this point.
	renewStart time.Time

	// foreignHolder is true if the lease was held by another node when it
	// has last been read.
	foreignHolder bool

	// bindNotBefore is the point in time before which the egress IPs of the
	// group must not be assigned although the local node holds the lease, as
	// its previous holder may still be using them.
	bindNotBefore time.Time
}

// haElectorRun is a single attempt of an elector to acquire and hold the
// lease. A new one is started every time the lease is lost.
//
// The fields are protected by the mutex of the Manager.
type haElectorRun struct {
	cancel context.CancelFunc

	// stopped is set once the run is over. Callbacks of the run which are
	// delivered late must be ignored.
	stopped bool
}

// haLeaseLock wraps a lease lock to get notified about the state of the lease
// as seen by the API server, and to defer to the other nodes.
//
// The election does not know about priorities: the first node which notices
// that the lease is free acquires it. A node which is not able to assign all
// the egress IPs of the group has to leave the lease to the nodes which are,
// if there are any. This is done by showing such a node a lease which stays
// held for longer than it actually is, see haDeferredRecord: the other nodes
// get to acquire the lease first, and the node still acquires it if none of
// them does.
//
// It is only used by a single goroutine at a time.
type haLeaseLock struct {
	resourcelock.Interface

	onRead  func(record *resourcelock.LeaderElectionRecord)
	onWrite func(start time.Time, record resourcelock.LeaderElectionRecord, created bool)

	// deferred returns true if the local node has to leave the lease to the
	// other nodes. It is called after onRead.
	deferred func() bool

	// releasedDelay and expiredDelay are the amounts of time for which the
	// local node defers the acquisition of a lease which has been released,
	// or does not exist, and of one which has expired.
	releasedDelay time.Duration
	expiredDelay  time.Duration

	// missing is true if the lease did not exist when it has last been read,
	// while the election has been told that it does.
	missing bool
}

func (l *haLeaseLock) Get(ctx context.Context) (*resourcelock.LeaderElectionRecord, []byte, error) {
	l.missing = false

	record, raw, err := l.Interface.Get(ctx)
	switch {
	case err == nil:
		l.onRead(record)
	case apierrors.IsNotFound(err):
		// The election creates the lease right away, unless the local node
		// has to defer to the other nodes.
		record, raw = nil, nil
	default:
		return nil, nil, err
	}

	if !l.deferred() {
		return record, raw, err
	}

	l.missing = record == nil
	record, raw = haDeferredRecord(record, raw, l.Identity(), l.releasedDelay, l.expiredDelay)
	return record, raw, nil
}

func (l *haLeaseLock) Create(ctx context.Context, record resourcelock.LeaderElectionRecord) error {
	l.missing = false

	start := time.Now()
	if err := l.Interface.Create(ctx, record); err != nil {
		return err
	}
	l.onWrite(start, record, true)
	return nil
}

func (l *haLeaseLock) Update(ctx context.Context, record resourcelock.LeaderElectionRecord) error {
	if l.missing {
		// The election acquires a lease which does not exist.
		return l.Create(ctx, record)
	}

	start := time.Now()
	if err := l.Interface.Update(ctx, record); err != nil {
		return err
	}
	l.onWrite(start, record, false)
	return nil
}

// haDeferredRecord returns the election record, and its raw form, which is
// shown instead of the given one to a node which has to leave the lease to
// the other nodes. The given record is nil if the lease does not exist.
//
// The election takes a lease once its holder has not renewed it for the
// duration found in the record, counted from the point in time at which the
// election has first seen the record. A lease which has been released has no
// holder, it is taken right away. The returned record makes the lease last
// longer: for releasedDelay if it is not held by anyone, and for expiredDelay
// on top of its duration if it is.
//
// A lease which is held by the local node itself, from a previous election,
// is no exception: the local node waits for it to expire like the other
// nodes, instead of carrying on with it.
func haDeferredRecord(record *resourcelock.LeaderElectionRecord, raw []byte, identity string,
	releasedDelay, expiredDelay time.Duration) (*resourcelock.LeaderElectionRecord, []byte) {
	// The duration of a lease is a number of seconds.
	seconds := func(d time.Duration) int {
		return int((d + time.Second - 1) / time.Second)
	}

	var deferred resourcelock.LeaderElectionRecord
	if record != nil {
		deferred = *record
	}

	switch deferred.HolderIdentity {
	case "":
		deferred.HolderIdentity = haDeferredHolder
		deferred.LeaseDurationSeconds = seconds(releasedDelay)
	case identity:
		deferred.HolderIdentity = haDeferredHolder
		deferred.LeaseDurationSeconds += seconds(expiredDelay)
	default:
		deferred.LeaseDurationSeconds += seconds(expiredDelay)
	}

	// The election notices that the lease has changed by comparing the raw
	// records: the one of a lease which is deferred to must differ from the
	// one of the same lease when it is not, as they do not last equally long.
	return &deferred, append(slices.Clone(raw), haDeferredHolder...)
}

// startElectorLocked makes the local node take part in the election of the
// active node of the given group.
func (ha *haManager) startElectorLocked(g *haGroup) {
	ctx, cancel := context.WithCancel(ha.ctx)
	e := &haElector{
		ha:        ha,
		group:     g.key,
		leaseName: g.leaseName,
		identity:  ha.manager.localNodeLocked().Name,
		ctx:       ctx,
		cancel:    cancel,
		done:      make(chan struct{}),
		previous:  ha.draining[g.leaseName],
	}
	ha.electors[g.leaseName] = e

	ha.wg.Go(e.run)
}

// stopElectorLocked makes the local node leave the election. The caller is
// responsible for removing the egress IPs of the group before the mutex is
// released, as the lease is given up right after.
func (ha *haManager) stopElectorLocked(e *haElector) {
	delete(ha.electors, e.leaseName)
	e.leading = false
	ha.draining[e.leaseName] = e.done
	e.cancel()
}

func (e *haElector) run() {
	ha := e.ha
	m := ha.manager

	defer func() {
		m.Lock()
		if ha.draining[e.leaseName] == (<-chan struct{})(e.done) {
			delete(ha.draining, e.leaseName)
		}
		m.Unlock()
		close(e.done)
	}()

	// The lease must not be acquired again before the previous election has
	// given it up.
	if e.previous != nil {
		<-e.previous
	}

	lock := &haLeaseLock{
		Interface: &resourcelock.LeaseLock{
			LeaseMeta: metav1.ObjectMeta{
				Namespace: ha.namespace,
				Name:      e.leaseName,
			},
			Client: ha.clientset.CoordinationV1(),
			LockConfig: resourcelock.ResourceLockConfig{
				Identity: e.identity,
			},
			Labels: map[string]string{
				haLeaseLabel: "true",
			},
		},
		onRead:        e.onLeaseRead,
		onWrite:       e.onLeaseWritten,
		deferred:      e.deferred,
		releasedDelay: haDeferReleasedRetries * ha.config.EgressGatewayHARetryPeriod,
		expiredDelay:  haDeferExpiredRetries * ha.config.EgressGatewayHARetryPeriod,
	}

	for e.ctx.Err() == nil {
		e.runOnce(lock)

		// The lease has been lost. Wait a moment before trying again.
		select {
		case <-e.ctx.Done():
		case <-time.After(ha.config.EgressGatewayHARetryPeriod):
		}
	}

	e.release(lock)
}

// runOnce tries to acquire the lease and holds it for as long as possible.
func (e *haElector) runOnce(lock resourcelock.Interface) {
	ha := e.ha
	m := ha.manager

	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	run := &haElectorRun{cancel: cancel}

	m.Lock()
	e.current = run
	m.Unlock()

	elector, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Name: e.leaseName,
		Lock: lock,

		// The lease is released by the elector itself, once the egress IPs
		// have been removed.
		ReleaseOnCancel: false,

		LeaseDuration: ha.config.EgressGatewayHALeaseDuration,
		RenewDeadline: ha.config.EgressGatewayHARenewDeadline,
		RetryPeriod:   ha.config.EgressGatewayHARetryPeriod,

		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(ctx context.Context) {
				e.onStartedLeading(ctx, run)
			},
			OnStoppedLeading: func() {
				e.onStoppedLeading(run)
			},
		},
	})
	if err != nil {
		// The timings are validated on startup.
		ha.logger.Error("Failed to set up the election of the active egress gateway",
			logfields.Error, err,
			logfields.Name, e.leaseName,
		)
		return
	}

	elector.Run(ctx)
}

// onLeaseRead is called after the lease has been read from the API server,
// which only happens when the local node is not the undisputed holder.
func (e *haElector) onLeaseRead(record *resourcelock.LeaderElectionRecord) {
	ha := e.ha
	m := ha.manager

	m.Lock()
	defer m.Unlock()

	e.foreignHolder = record.HolderIdentity != "" && record.HolderIdentity != e.identity
	if !e.foreignHolder {
		return
	}

	// The lease is held by another node. If the local node is still active,
	// for instance because the lease has been deleted and created again, it
	// has to step down right away instead of waiting for the renew deadline.
	e.held = false
	if e.leading {
		e.stepDownLocked("lease acquired by " + record.HolderIdentity)
		if e.current != nil {
			e.current.cancel()
		}
	}
}

// deferred returns true if the local node has to leave the lease to the other
// nodes for now: it does not hold the lease, and it is not able to assign all
// the egress IPs of the group.
func (e *haElector) deferred() bool {
	ha := e.ha
	m := ha.manager

	m.Lock()
	defer m.Unlock()

	if e.held {
		return false
	}

	g := ha.groups[e.group]
	return g != nil && g.degraded
}

// onLeaseWritten is called after the lease has been created or updated by
// the local node.
func (e *haElector) onLeaseWritten(start time.Time, record resourcelock.LeaderElectionRecord, created bool) {
	ha := e.ha
	m := ha.manager

	m.Lock()
	defer m.Unlock()

	if record.HolderIdentity != e.identity {
		e.held = false
		return
	}

	if created && e.deletedUnderHolderLocked() {
		// The lease was held by another node, and it did not exist anymore:
		// it has been deleted. Unlike a holder whose lease has expired or
		// which has released it, the previous holder does not know yet that
		// it has to stop using the egress IPs. It only does for sure once the
		// lease it has last renewed would have expired.
		e.bindNotBefore = time.Now().Add(ha.config.EgressGatewayHALeaseDuration)
		ha.logger.Warn("The lease of a highly available egress gateway has been deleted while it was held by another node, "+
			"the egress IPs are assigned once that node has given them up",
			logfields.Name, e.leaseName,
		)
	}

	e.foreignHolder = false
	e.held = true
	e.renewStart = start

	// The lease has been renewed: extend the lifetime of the egress IPs.
	if e.leading && ha.syncBindingsLocked() {
		// An egress IP could be assigned which could not before, or the
		// other way around.
		m.setEventBitmap(eventUpdateHA)
		m.reconciliationTrigger.TriggerWithReason("egress IP assignment changed")
	}
}

// deletedUnderHolderLocked returns true if the lease, which has just been
// created by the local node, has been held by another node before.
func (e *haElector) deletedUnderHolderLocked() bool {
	ha := e.ha

	// The lease as it has last been read by the election.
	if e.foreignHolder {
		return true
	}

	// The lease as it has last been observed: either the deletion has not
	// been observed yet, or it has been observed a moment ago.
	if lease, ok := ha.leases[e.leaseName]; ok && lease.holder != "" && lease.holder != e.identity {
		return true
	}
	if deleted, ok := ha.deletedLeases[e.leaseName]; ok && deleted.holder != e.identity &&
		time.Since(deleted.at) < ha.config.EgressGatewayHALeaseDuration {
		return true
	}

	return false
}

func (e *haElector) onStartedLeading(ctx context.Context, run *haElectorRun) {
	ha := e.ha
	m := ha.manager

	m.Lock()
	defer m.Unlock()

	if run.stopped || ctx.Err() != nil || ha.electors[e.leaseName] != e {
		return
	}

	ha.logger.Info("Local node is now the active egress gateway",
		logfields.Name, e.leaseName,
	)

	e.leading = true
	m.setEventBitmap(eventUpdateHA)
	m.reconcileLocked()
}

func (e *haElector) onStoppedLeading(run *haElectorRun) {
	ha := e.ha
	m := ha.manager

	m.Lock()
	defer m.Unlock()

	run.stopped = true
	e.stepDownLocked("lease lost")
}

// stepDownLocked stops using the egress IPs of the group, if the local node
// is the active gateway.
func (e *haElector) stepDownLocked(reason string) {
	if !e.leading {
		return
	}

	ha := e.ha
	m := ha.manager

	ha.logger.Info("Local node is not the active egress gateway anymore",
		logfields.Name, e.leaseName,
		logfields.Reason, reason,
	)

	e.leading = false
	m.setEventBitmap(eventUpdateHA)
	m.reconcileLocked()
}

// release gives up the lease, if it is held by the local node, so that
// another node can take over without waiting for it to expire. It must only
// be called after the egress IPs have been removed.
func (e *haElector) release(lock *haLeaseLock) {
	ha := e.ha
	m := ha.manager

	m.Lock()
	held := e.held
	e.held = false
	unremoved := time.Now().Before(ha.unremoved[e.leaseName])
	m.Unlock()

	if !held {
		return
	}

	if unremoved {
		// Another node would take over right away, while the local node is
		// still using an egress IP.
		ha.logger.Warn("Not releasing the egress gateway lease as an egress IP could not be removed, "+
			"another node takes over once the lease has expired",
			logfields.Name, e.leaseName,
		)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), haReleaseTimeout)
	defer cancel()

	// The lease as it is, not the way the election is shown it.
	record, _, err := lock.Interface.Get(ctx)
	if err != nil {
		if !apierrors.IsNotFound(err) {
			ha.logger.Warn("Failed to release the egress gateway lease, another node takes over once it has expired",
				logfields.Error, err,
				logfields.Name, e.leaseName,
			)
		}
		return
	}

	if record.HolderIdentity != e.identity {
		return
	}

	now := metav1.NewTime(time.Now())
	err = lock.Interface.Update(ctx, resourcelock.LeaderElectionRecord{
		LeaderTransitions:    record.LeaderTransitions,
		LeaseDurationSeconds: 1,
		RenewTime:            now,
		AcquireTime:          now,
	})
	if err != nil {
		ha.logger.Warn("Failed to release the egress gateway lease, another node takes over once it has expired",
			logfields.Error, err,
			logfields.Name, e.leaseName,
		)
		return
	}

	ha.logger.Info("Released egress gateway lease",
		logfields.Name, e.leaseName,
	)
}

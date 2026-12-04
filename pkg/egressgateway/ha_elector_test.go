// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

package egressgateway

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/tools/leaderelection/resourcelock"

	"github.com/cilium/cilium/pkg/time"
)

func TestHADeferredRecord(t *testing.T) {
	const (
		identity = "node1"

		// The delays are rounded up to whole seconds.
		releasedDelay = 1500 * time.Millisecond
		expiredDelay  = 2500 * time.Millisecond
	)

	tests := []struct {
		name   string
		record *resourcelock.LeaderElectionRecord

		wantHolder   string
		wantDuration int
	}{
		{
			name:         "lease does not exist",
			wantHolder:   haDeferredHolder,
			wantDuration: 2,
		},
		{
			name:         "lease has been released",
			record:       &resourcelock.LeaderElectionRecord{LeaseDurationSeconds: 1, LeaderTransitions: 7},
			wantHolder:   haDeferredHolder,
			wantDuration: 2,
		},
		{
			name:         "lease is held by another node",
			record:       &resourcelock.LeaderElectionRecord{HolderIdentity: "node2", LeaseDurationSeconds: 15, LeaderTransitions: 7},
			wantHolder:   "node2",
			wantDuration: 18,
		},
		{
			// The election would carry on with the lease right away otherwise.
			name:         "lease is held by the local node from a previous election",
			record:       &resourcelock.LeaderElectionRecord{HolderIdentity: identity, LeaseDurationSeconds: 15, LeaderTransitions: 7},
			wantHolder:   haDeferredHolder,
			wantDuration: 18,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var raw, original []byte
			if tt.record != nil {
				var err error
				raw, err = json.Marshal(*tt.record)
				require.NoError(t, err)
				original = append(original, raw...)
			}

			deferred, deferredRaw := haDeferredRecord(tt.record, raw, identity, releasedDelay, expiredDelay)
			assert.Equal(t, tt.wantHolder, deferred.HolderIdentity)
			assert.Equal(t, tt.wantDuration, deferred.LeaseDurationSeconds)

			// The election tells the leases apart by their raw record: it must
			// notice that the lease does not last as long as before when the
			// local node stops deferring, and the other way around.
			assert.NotEqual(t, raw, deferredRaw)
			assert.NotEmpty(t, deferredRaw)

			// The election must not notice anything while the lease stays as
			// it is.
			_, again := haDeferredRecord(tt.record, raw, identity, releasedDelay, expiredDelay)
			assert.Equal(t, deferredRaw, again)

			// The record of the lease itself is left alone.
			assert.Equal(t, original, raw)
			if tt.record != nil {
				assert.Equal(t, tt.record.LeaderTransitions, deferred.LeaderTransitions)
				assert.NotEqual(t, tt.wantDuration, tt.record.LeaseDurationSeconds)
			}
		})
	}
}

// fakeLeaseLock is a lease as the API server knows it.
type fakeLeaseLock struct {
	// record is nil if the lease does not exist.
	record *resourcelock.LeaderElectionRecord

	created int
	updated int
}

func (l *fakeLeaseLock) Get(ctx context.Context) (*resourcelock.LeaderElectionRecord, []byte, error) {
	if l.record == nil {
		return nil, nil, apierrors.NewNotFound(coordinationv1.Resource("leases"), "lease")
	}
	record := *l.record
	raw, err := json.Marshal(record)
	return &record, raw, err
}

func (l *fakeLeaseLock) Create(ctx context.Context, record resourcelock.LeaderElectionRecord) error {
	if l.record != nil {
		return apierrors.NewAlreadyExists(coordinationv1.Resource("leases"), "lease")
	}
	l.record = &record
	l.created++
	return nil
}

func (l *fakeLeaseLock) Update(ctx context.Context, record resourcelock.LeaderElectionRecord) error {
	if l.record == nil {
		return apierrors.NewNotFound(coordinationv1.Resource("leases"), "lease")
	}
	l.record = &record
	l.updated++
	return nil
}

func (l *fakeLeaseLock) RecordEvent(string) {}

func (l *fakeLeaseLock) Identity() string {
	return "node1"
}

func (l *fakeLeaseLock) Describe() string {
	return "kube-system/lease"
}

func TestHALeaseLock(t *testing.T) {
	const (
		releasedDelay = 3 * time.Second
		expiredDelay  = 5 * time.Second
	)

	var (
		ctx = t.Context()

		// deferred tells if the local node has to leave the lease to the
		// other nodes.
		deferred bool

		// read are the holders of the lease the election has been notified
		// about.
		read []string

		// written tells for each write the election has been notified about
		// if it has created the lease.
		written []bool
	)

	api := &fakeLeaseLock{}
	lock := &haLeaseLock{
		Interface: api,
		onRead: func(record *resourcelock.LeaderElectionRecord) {
			read = append(read, record.HolderIdentity)
		},
		onWrite: func(start time.Time, record resourcelock.LeaderElectionRecord, created bool) {
			written = append(written, created)
		},
		deferred:      func() bool { return deferred },
		releasedDelay: releasedDelay,
		expiredDelay:  expiredDelay,
	}
	own := resourcelock.LeaderElectionRecord{HolderIdentity: api.Identity(), LeaseDurationSeconds: 15}
	other := resourcelock.LeaderElectionRecord{HolderIdentity: "node2", LeaseDurationSeconds: 15}

	// A node which does not defer to the other nodes sees the lease as it
	// is. The election creates a lease which does not exist right away.
	_, _, err := lock.Get(ctx)
	require.True(t, apierrors.IsNotFound(err), "unexpected error: %v", err)
	assert.Empty(t, read)

	// A node which defers to the other nodes is shown a lease which is held
	// for a moment instead.
	deferred = true
	record, raw, err := lock.Get(ctx)
	require.NoError(t, err)
	assert.Equal(t, haDeferredHolder, record.HolderIdentity)
	assert.Equal(t, 3, record.LeaseDurationSeconds)
	assert.NotEmpty(t, raw)
	assert.Empty(t, read)

	// The election acquires the lease once that moment has passed, by
	// updating it: the lease is created.
	require.NoError(t, lock.Update(ctx, own))
	assert.Equal(t, 1, api.created)
	assert.Equal(t, 0, api.updated)
	assert.Equal(t, []bool{true}, written)

	// The lease is renewed without reading it.
	require.NoError(t, lock.Update(ctx, own))
	assert.Equal(t, 1, api.created)
	assert.Equal(t, 1, api.updated)
	assert.Equal(t, []bool{true, false}, written)

	// The holder of the lease does not defer to the other nodes.
	deferred = false
	record, raw, err = lock.Get(ctx)
	require.NoError(t, err)
	assert.Equal(t, own, *record)
	ownRaw, err := json.Marshal(own)
	require.NoError(t, err)
	assert.Equal(t, ownRaw, raw)
	assert.Equal(t, []string{own.HolderIdentity}, read)

	// Another node creates the lease before the local node, which defers,
	// gets to do it.
	api.record = nil
	deferred = true
	_, _, err = lock.Get(ctx)
	require.NoError(t, err)
	api.record = &other
	err = lock.Update(ctx, own)
	require.True(t, apierrors.IsAlreadyExists(err), "unexpected error: %v", err)
	assert.Equal(t, other, *api.record)
	assert.Len(t, written, 2)

	// The local node waits for longer than the other nodes for that lease to
	// expire. The election is notified about the lease as it is.
	read = nil
	record, _, err = lock.Get(ctx)
	require.NoError(t, err)
	assert.Equal(t, other.HolderIdentity, record.HolderIdentity)
	assert.Equal(t, 20, record.LeaseDurationSeconds)
	assert.Equal(t, []string{other.HolderIdentity}, read)

	// The lease is updated when it is acquired, as it exists.
	require.NoError(t, lock.Update(ctx, own))
	assert.Equal(t, 1, api.created)
	assert.Equal(t, 2, api.updated)
	assert.Equal(t, []bool{true, false, false}, written)

	// A lease which has been released is not taken right away either.
	api.record = &resourcelock.LeaderElectionRecord{LeaseDurationSeconds: 1}
	record, _, err = lock.Get(ctx)
	require.NoError(t, err)
	assert.Equal(t, haDeferredHolder, record.HolderIdentity)
	assert.Equal(t, 3, record.LeaseDurationSeconds)
}

package context

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/idgenerator"
)

// A one-ID allocator makes reuse deterministic without sleeps or allocator hooks.
// Freeing old twice must not free the new owner's lease or remove its pool entry.
func TestIssue1321RanUeIDReusedThenOldRemove(t *testing.T) {
	previous := amfUeNGAPIDGenerator
	const id = MaxValueOfAmfUeNgapId
	_, occupied := GetSelf().RanUePool.Load(id)
	require.False(t, occupied)
	amfUeNGAPIDGenerator = idgenerator.NewGenerator(id, id)
	t.Cleanup(func() { GetSelf().RanUePool.Delete(id); amfUeNGAPIDGenerator = previous })
	ran := &AmfRan{AnType: models.AccessType_3_GPP_ACCESS, Log: logger.NgapLog}
	old, err := ran.NewRanUe(1)
	require.NoError(t, err)
	require.NoError(t, old.Remove())
	replacement, err := ran.NewRanUe(2)
	require.NoError(t, err)
	require.Equal(t, old.AmfUeNgapId, replacement.AmfUeNgapId)
	require.NoError(t, old.Remove())
	assert.Same(
		t,
		replacement,
		GetSelf().RanUeFindByAmfUeNgapID(id),
		"old Remove must not delete the new owner of this ID",
	)
	third, err := ran.NewRanUe(3)
	assert.Error(t, err, "ID must remain allocated to replacement; repeated old removal cannot free it")
	if third != nil {
		if removeErr := third.Remove(); removeErr != nil {
			t.Error(removeErr)
		}
	}
	if removeErr := replacement.Remove(); removeErr != nil {
		t.Error(removeErr)
	}
}

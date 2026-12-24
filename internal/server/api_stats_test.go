package server

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

// Zeros while the database is down would read as "no attacks", so /api/stats
// fails the way the other endpoints and doc/api.md say.
func TestStatsWithoutDatabaseIsAnError(t *testing.T) {
	a := newAPITestServer(t, "api-stats", nil)
	rec := a.do(http.MethodGet, "/api/stats", "")
	if e := decodeAPIError(t, rec); rec.Code != http.StatusServiceUnavailable || e.Code != "QP-INST-005" || e.Error == "" {
		t.Errorf("no database: %d %s", rec.Code, rec.Body)
	}

	a.s.database = &leakyDB{err: errors.New("dial tcp 172.20.0.2:9000: connection refused")}
	rec = a.do(http.MethodGet, "/api/stats", "")
	if e := decodeAPIError(t, rec); rec.Code != http.StatusInternalServerError || e.Error != "internal error" || strings.Contains(rec.Body.String(), "172.20") {
		t.Errorf("a database that stopped answering: %d %s", rec.Code, rec.Body)
	}

	// An answering database with nothing in it is still a plain zero.
	a.s.database = &fakeDB{}
	if rec := a.do(http.MethodGet, "/api/stats", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"total_events":0`) {
		t.Errorf("an empty database: %d %s", rec.Code, rec.Body)
	}
}

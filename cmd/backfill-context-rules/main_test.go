package main

import (
	"context"
	"database/sql/driver"
	"errors"
	"regexp"
	"testing"
	"time"

	sqlmock "github.com/DATA-DOG/go-sqlmock"
	db "github.com/latch/backend/internal/db/generated"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHasAllSignersDefaultRule(t *testing.T) {
	const account = "CBZ3UK4O2F6GD242RCKVSQ6REK3T3KDG2DEABCJI7ZTT3WSJ3HEDMKHW"
	query := regexp.QuoteMeta("FROM webapp.context_rules\nWHERE smart_account_address = $1 AND status = 'active'")
	row := func(scope, signers, policies string) []driver.Value {
		return []driver.Value{"6f1c1d2e-1111-4222-8333-444455556666", account, int64(0), "admin", scope, nil, "default", nil,
			[]byte(signers), []byte(policies), "active", nil, nil, time.Now(), time.Now()}
	}
	two := `[{"kind":"Delegated"},{"kind":"External"}]`
	tests := []struct {
		name    string
		rows    [][]driver.Value
		err     error
		want    bool
		wantErr string
	}{
		{"one signer", [][]driver.Value{row("default", `[{"kind":"External"}]`, `[]`)}, nil, false, ""},
		{"two signers, no policy", [][]driver.Value{row("default", two, `[]`)}, nil, true, ""},
		{"two signers with a threshold", [][]driver.Value{row("default", two, `[{"kind":"threshold"}]`)}, nil, false, ""},
		{"call-contract rule is not the admin rule", [][]driver.Value{row("call_contract", two, `[]`)}, nil, false, ""},
		{"query fails", nil, errors.New("db down"), false, "list indexed rules"},
		{"bad signers", [][]driver.Value{row("default", `{`, `[]`)}, nil, false, "decode signers"},
		{"bad policies", [][]driver.Value{row("default", two, `{`)}, nil, false, "decode policies"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sqlDB, mock, err := sqlmock.New()
			require.NoError(t, err)
			defer sqlDB.Close()
			q := mock.ExpectQuery(query).WithArgs(account)
			if tc.err != nil {
				q.WillReturnError(tc.err)
			} else {
				rows := sqlmock.NewRows([]string{"id", "smart_account_address", "rule_id", "purpose", "scope_kind", "scope_target", "name",
					"valid_until_ledger", "signers", "policies", "status", "created_tx_hash", "removed_tx_hash", "created_at", "updated_at"})
				for _, r := range tc.rows {
					rows.AddRow(r...)
				}
				q.WillReturnRows(rows)
			}
			got, err := hasAllSignersDefaultRule(context.Background(), db.New(sqlDB), account)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

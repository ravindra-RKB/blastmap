package jobs_test

import "blastmap/internal/store/db"

func extend(id int64, token string) db.ExtendLeaseParams {
	return db.ExtendLeaseParams{ID: id, Token: token, LeaseSeconds: 60}
}

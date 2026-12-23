package mysql

import (
	"strings"
	"testing"
)

// serve and the other commands print the error, and the driver quotes what it cannot read.
func TestABadDSNIsNotPrinted(t *testing.T) {
	for _, dsn := range []string{
		"gateway:S3cretPw/af", "gateway:S3cretPw", "gateway@S3cretPw/af", "gateway:x@tcp(db:3306)/af?timeout=S3cretPw", "gateway:x@S3cretPw(db/af", "mysql://gateway:S3cretPw@db:3306/af",
	} {
		db, err := Open(t.Context(), dsn)
		if err == nil {
			_ = db.Close()
			t.Errorf("%s was opened", dsn)
		} else if strings.Contains(err.Error(), "S3cret") || !strings.Contains(err.Error(), "user:password@tcp(host:port)/database") {
			t.Errorf("%s: %v", dsn, err)
		}
	}
}

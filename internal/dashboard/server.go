package dashboard

import (
	"embed"
	"fmt"
	"io/fs"
	"net/http"

	"github.com/tridv/guardctl/internal/store"
)

//go:embed static/*
var staticFS embed.FS

// NewServer builds the combined dashboard handler: the JSON API under
// /api/*, and the static single-page UI everywhere else. Bundled into the
// binary via embed.FS so `guardctl serve` needs no separate assets
// directory to ship alongside it.
func NewServer(s *store.Store, password string) (http.Handler, error) {
	if password == "" {
		return nil, fmt.Errorf("dashboard requires a password (set --password or GUARDCTL_DASHBOARD_PASSWORD)")
	}

	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}

	api := NewAPIHandler(s, password)
	fileServer := http.FileServer(http.FS(sub))

	mux := http.NewServeMux()
	mux.Handle("/api/", api)
	mux.Handle("/", fileServer)
	return mux, nil
}

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"time"

	"github.com/heawoodhq/heawood/pkg/render"
	"github.com/heawoodhq/heawood/pkg/rules"
	"github.com/spf13/cobra"
)

// htmlReport is the saved snapshot as a page.
func htmlReport(ctx context.Context, db string) ([]byte, error) {
	s, err := loadSnapshot(ctx, db)
	if err != nil {
		return nil, err
	}
	var page bytes.Buffer
	err = render.HTML(&page, render.Report{
		Cloud: string(s.meta.Provider), Account: s.meta.Account, TakenAt: s.meta.TakenAt,
		Limitations: s.meta.Limitations, Findings: s.analysis.Findings,
		Graph: s.analysis.Graph, AgentPaths: rules.AgentPaths(s.analysis.Graph),
	})
	return page.Bytes(), err
}

func newDashboardCmd() *cobra.Command {
	var db string
	var port int
	cmd := &cobra.Command{
		Use:   "dashboard",
		Short: "Look at the saved snapshot in a browser, on this machine only",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Say now that there is nothing to show, not on the first visit.
			done := working(cmd.ErrOrStderr(), "Working out what can reach what")
			_, err := htmlReport(cmd.Context(), db)
			done()
			if err != nil {
				return err
			}
			// Loopback only, and no flag to change that: the page describes the
			// account and there is no sign-in.
			listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if err != nil {
				return err
			}
			address := listener.Addr().String()
			server := &http.Server{Handler: dashboard(db, address), ReadHeaderTimeout: 5 * time.Second}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			go func() {
				<-ctx.Done()
				server.Close()
			}()

			out := newScreen(cmd.OutOrStdout())
			out.title("Dashboard, on this machine only")
			fmt.Fprintf(out, "%sDashboard at %s %s\n", out.mark("✓", out.Good), render.Paint(out.Brand, "http://"+address), render.Paint(out.Dim, "(press Ctrl-C to stop)"))
			if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&db, "db", "", "snapshot file (default ~/.heawood/state.db)")
	cmd.Flags().IntVar(&port, "port", 7676, "port to listen on; 0 picks a free one")
	return cmd
}

// dashboard serves the report at address. The snapshot is read on each visit, so
// reloading the page shows the latest sync.
func dashboard(db, address string) http.Handler {
	_, port, _ := net.SplitHostPort(address)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		page, err := htmlReport(r.Context(), db)
		if err != nil {
			http.Error(w, render.Clean(err.Error()), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Write(page)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A web site can point its own name at 127.0.0.1 and read what answers,
		// so answer only to the names this machine goes by.
		if r.Host != net.JoinHostPort("127.0.0.1", port) && r.Host != net.JoinHostPort("localhost", port) {
			http.Error(w, "unknown host", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

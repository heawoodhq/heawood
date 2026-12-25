package main

import (
	"context"
	"fmt"
	"time"

	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/provider"
	"github.com/heawoodhq/heawood/pkg/providers/aws"
	"github.com/heawoodhq/heawood/pkg/store"
	"github.com/spf13/cobra"
)

// signIn says which account to read.
type signIn struct {
	cloud   cloud.Name
	profile string
	regions []string
}

type opener func(context.Context, signIn) (provider.Provider, error)

// openProvider is the one place that picks a cloud.
func openProvider(ctx context.Context, in signIn) (provider.Provider, error) {
	switch in.cloud {
	case cloud.AWS:
		p, err := aws.Open(ctx, aws.Options{Profile: in.profile, Regions: in.regions})
		if err != nil {
			return nil, err
		}
		return p, nil
	}
	return nil, fmt.Errorf("cloud %q is not supported (supported: %s)", in.cloud, cloud.AWS)
}

func newSyncCmd(open opener) *cobra.Command {
	in := signIn{}
	var name, db string
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Read an account and save a snapshot of it on this machine",
		Long: "Read an account with read-only calls and save a snapshot of it on this machine.\n" +
			"Secret values and object contents are never read, and nothing is sent anywhere else.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, out := cmd.Context(), cmd.OutOrStdout()
			in.cloud = cloud.Name(name)
			path, err := dbPath(db)
			if err != nil {
				return err
			}
			p, err := open(ctx, in)
			if err != nil {
				return err
			}
			started := time.Now()
			result, err := p.Collect(ctx)
			if err != nil {
				return err
			}
			took := time.Since(started)

			s, err := store.Open(ctx, path)
			if err != nil {
				return err
			}
			defer s.Close()
			meta := store.Meta{Provider: p.Cloud(), Account: result.Account, TakenAt: started, Duration: took, Snapshot: result.Snapshot}
			for _, l := range result.Limitations {
				meta.Limitations = append(meta.Limitations, l.String())
			}
			if err := s.Save(ctx, result.Graph, meta); err != nil {
				return err
			}

			fmt.Fprintf(out, "Synced %s account %s in %s: %d resources, %d links.\n",
				p.Cloud(), result.Account, took.Round(time.Second/10), result.Graph.NodeCount(), result.Graph.EdgeCount())
			fmt.Fprintf(out, "Saved to %s\n", path)
			if len(meta.Limitations) > 0 {
				fmt.Fprintf(out, "\nCould not read %d things, so results may be incomplete:\n", len(meta.Limitations))
				for _, l := range meta.Limitations {
					fmt.Fprintf(out, "  %s\n", l)
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "cloud", string(cloud.AWS), "cloud to read")
	cmd.Flags().StringVar(&in.profile, "profile", "", "AWS profile to sign in with")
	cmd.Flags().StringSliceVar(&in.regions, "region", nil, "region to read; repeat for more (default every region)")
	cmd.Flags().StringVar(&db, "db", "", "snapshot file (default ~/.heawood/state.db)")
	return cmd
}

func dbPath(flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	return store.DefaultPath()
}

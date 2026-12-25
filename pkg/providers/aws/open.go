package aws

import (
	"context"
	"fmt"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/heawoodhq/heawood/pkg/provider"
)

// Options say how to sign in and what to read.
type Options struct {
	// Profile is a profile from the AWS config files. Empty uses the usual
	// environment variables and default profile.
	Profile string
	// Regions limits what is read. Empty reads every region the account has.
	Regions []string
	// Progress, if set, is given every step whenever one of them changes. Calls
	// do not overlap, and it must return quickly.
	Progress func([]provider.Step)
}

// Open signs in and returns a provider for that account.
func Open(ctx context.Context, o Options) (*Provider, error) {
	load := []func(*config.LoadOptions) error{
		// Reading an account makes many calls, so slow down rather than fail
		// when AWS throttles them.
		config.WithRetryMode(awssdk.RetryModeAdaptive),
		config.WithRetryMaxAttempts(8),
	}
	if o.Profile != "" {
		load = append(load, config.WithSharedConfigProfile(o.Profile))
	}
	cfg, err := config.LoadDefaultConfig(ctx, load...)
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration: %w", err)
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	who, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, fmt.Errorf("sign in to AWS: %w", err)
	}
	p := New(cfg, awssdk.ToString(who.Account))
	if len(o.Regions) > 0 {
		p.regions = func(context.Context) ([]string, error) { return o.Regions, nil }
	}
	p.progress = o.Progress
	return p, nil
}

package collect

import (
	"context"
	"errors"
	"slices"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	s3controltypes "github.com/aws/aws-sdk-go-v2/service/s3control/types"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/smithy-go"
	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

// Data reads the databases, secrets and parameters of the given regions, and
// the account's buckets, with the same handling of failures as Network.
func (c *Collector) Data(ctx context.Context, accountID string, regions []string) (inventory.Data, []cloud.Limitation, error) {
	c.expect(len(regions))
	// Buckets go first, so that how much there is to read is known early.
	var out inventory.Data
	var global limitations
	out.Buckets = c.buckets(ctx, &global)
	out.AccountPublicAccessBlock = c.accountBlock(ctx, accountID, &global)
	parts, regional, err := perRegion(ctx, c, regions, func(region string, lim *limitations) inventory.Data {
		var out inventory.Data
		r := &reader{region: region, lim: lim}
		r.read("rds:DescribeDBInstances", func() (err error) {
			out.Databases, err = databases(ctx, c.RDS(region), region)
			return err
		})
		r.read("secretsmanager:ListSecrets", func() (err error) {
			out.Secrets, err = secrets(ctx, c.Secrets(region), region)
			return err
		})
		r.read("ssm:DescribeParameters", func() (err error) {
			out.Parameters, err = parameters(ctx, c.SSM(region), region, accountID)
			return err
		})
		r.wg.Wait()
		return out
	})
	if err != nil {
		return inventory.Data{}, nil, err
	}
	for _, p := range parts {
		out.Databases = append(out.Databases, p.Databases...)
		out.Secrets = append(out.Secrets, p.Secrets...)
		out.Parameters = append(out.Parameters, p.Parameters...)
	}
	by(out.Databases, func(v inventory.Database) (string, string) { return v.Region, v.ARN })
	by(out.Secrets, func(v inventory.Secret) (string, string) { return v.Region, v.ARN })
	by(out.Parameters, func(v inventory.Parameter) (string, string) { return v.Region, v.ARN })
	by(out.Buckets, func(v inventory.Bucket) (string, string) { return v.Name, "" })
	return out, append(global.list, regional...), nil
}

func databases(ctx context.Context, api RDSAPI, region string) ([]inventory.Database, error) {
	var out []inventory.Database
	err := pages(ctx, rds.NewDescribeDBInstancesPaginator(api, &rds.DescribeDBInstancesInput{}), func(page *rds.DescribeDBInstancesOutput) {
		for _, d := range page.DBInstances {
			out = append(out, database(region, d))
		}
	})
	return out, err
}

func database(region string, d rdstypes.DBInstance) inventory.Database {
	out := inventory.Database{
		Region: region, ARN: str(d.DBInstanceArn), ID: str(d.DBInstanceIdentifier), ClusterID: str(d.DBClusterIdentifier),
		Engine: str(d.Engine), PubliclyAccessible: awssdk.ToBool(d.PubliclyAccessible), Encrypted: awssdk.ToBool(d.StorageEncrypted),
	}
	if d.Endpoint != nil {
		out.Port = awssdk.ToInt32(d.Endpoint.Port)
	}
	if d.DBSubnetGroup != nil {
		for _, s := range d.DBSubnetGroup.Subnets {
			out.SubnetIDs = append(out.SubnetIDs, str(s.SubnetIdentifier))
		}
	}
	for _, g := range d.VpcSecurityGroups {
		out.SecurityGroupIDs = append(out.SecurityGroupIDs, str(g.VpcSecurityGroupId))
	}
	slices.Sort(out.SubnetIDs)
	return out
}

func secrets(ctx context.Context, api SecretsAPI, region string) ([]inventory.Secret, error) {
	var out []inventory.Secret
	err := pages(ctx, secretsmanager.NewListSecretsPaginator(api, &secretsmanager.ListSecretsInput{}), func(page *secretsmanager.ListSecretsOutput) {
		for _, s := range page.SecretList {
			out = append(out, inventory.Secret{Region: region, ARN: str(s.ARN), Name: str(s.Name), RotationEnabled: awssdk.ToBool(s.RotationEnabled)})
		}
	})
	return out, err
}

func parameters(ctx context.Context, api SSMAPI, region, accountID string) ([]inventory.Parameter, error) {
	var out []inventory.Parameter
	err := pages(ctx, ssm.NewDescribeParametersPaginator(api, &ssm.DescribeParametersInput{}), func(page *ssm.DescribeParametersOutput) {
		for _, p := range page.Parameters {
			name, arn := str(p.Name), str(p.ARN)
			if arn == "" {
				arn = "arn:aws:ssm:" + region + ":" + accountID + ":parameter/" + strings.TrimPrefix(name, "/")
			}
			out = append(out, inventory.Parameter{Region: region, ARN: arn, Name: name, Type: string(p.Type)})
		}
	})
	return out, err
}

// buckets lists the account's buckets and reads how each is shared. A bucket
// is read in its own region.
func (c *Collector) buckets(ctx context.Context, lim *limitations) []inventory.Bucket {
	var out []inventory.Bucket
	err := pages(ctx, s3.NewListBucketsPaginator(c.S3("us-east-1"), &s3.ListBucketsInput{MaxBuckets: awssdk.Int32(1000)}), func(page *s3.ListBucketsOutput) {
		for _, b := range page.Buckets {
			out = append(out, inventory.Bucket{Name: str(b.Name), ARN: "arn:aws:s3:::" + str(b.Name), Region: str(b.BucketRegion)})
		}
	})
	if err != nil {
		lim.add("global", "s3:ListBuckets", err)
	}
	c.expect(len(out))
	for i := range out {
		done := c.reading(out[i].Name)
		c.bucket(ctx, &out[i], lim)
		done()
	}
	return out
}

func (c *Collector) bucket(ctx context.Context, b *inventory.Bucket, lim *limitations) {
	if b.Region == "" {
		location, err := c.S3("us-east-1").GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: &b.Name})
		if err != nil {
			lim.add("global", "s3:GetBucketLocation", err)
			return
		}
		switch b.Region = string(location.LocationConstraint); b.Region {
		case "": // how S3 says us-east-1
			b.Region = "us-east-1"
		case "EU":
			b.Region = "eu-west-1"
		}
	}
	api := c.S3(b.Region)

	block, err := api.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: &b.Name})
	switch {
	case hasCode(err, "NoSuchPublicAccessBlockConfiguration"):
	case err != nil:
		lim.add(b.Region, "s3:GetPublicAccessBlock", err)
	case block.PublicAccessBlockConfiguration != nil:
		b.PublicAccessBlock = publicAccessBlock(block.PublicAccessBlockConfiguration)
	}

	policy, err := api.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: &b.Name})
	switch {
	case hasCode(err, "NoSuchBucketPolicy"):
	case err != nil:
		lim.add(b.Region, "s3:GetBucketPolicy", err)
	default:
		b.Policy = str(policy.Policy)
	}

	acl, err := api.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: &b.Name})
	if err != nil {
		lim.add(b.Region, "s3:GetBucketAcl", err)
		return
	}
	for _, g := range acl.Grants {
		if g.Grantee != nil && isEveryone(g.Grantee) {
			b.PublicACL = append(b.PublicACL, string(g.Permission))
		}
	}
	slices.Sort(b.PublicACL)
	b.PublicACL = slices.Compact(b.PublicACL)
}

func isEveryone(g *s3types.Grantee) bool {
	uri := str(g.URI)
	return strings.HasSuffix(uri, "/global/AllUsers") || strings.HasSuffix(uri, "/global/AuthenticatedUsers")
}

func publicAccessBlock(c *s3types.PublicAccessBlockConfiguration) *inventory.PublicAccessBlock {
	return &inventory.PublicAccessBlock{
		BlockPublicACLs: awssdk.ToBool(c.BlockPublicAcls), IgnorePublicACLs: awssdk.ToBool(c.IgnorePublicAcls),
		BlockPublicPolicy: awssdk.ToBool(c.BlockPublicPolicy), RestrictPublicBuckets: awssdk.ToBool(c.RestrictPublicBuckets),
	}
}

func (c *Collector) accountBlock(ctx context.Context, accountID string, lim *limitations) *inventory.PublicAccessBlock {
	out, err := c.S3Account().GetPublicAccessBlock(ctx, &s3control.GetPublicAccessBlockInput{AccountId: &accountID})
	var none *s3controltypes.NoSuchPublicAccessBlockConfiguration
	switch {
	case errors.As(err, &none):
		// Nothing is blocked. That is different from not knowing, which is nil.
		return &inventory.PublicAccessBlock{}
	case err != nil:
		lim.add("global", "s3:GetAccountPublicAccessBlock", err)
	case out.PublicAccessBlockConfiguration != nil:
		p := out.PublicAccessBlockConfiguration
		return &inventory.PublicAccessBlock{
			BlockPublicACLs: awssdk.ToBool(p.BlockPublicAcls), IgnorePublicACLs: awssdk.ToBool(p.IgnorePublicAcls),
			BlockPublicPolicy: awssdk.ToBool(p.BlockPublicPolicy), RestrictPublicBuckets: awssdk.ToBool(p.RestrictPublicBuckets),
		}
	}
	return nil
}

// hasCode reports whether err is the AWS error with this code.
func hasCode(err error, code string) bool {
	var api smithy.APIError
	return errors.As(err, &api) && api.ErrorCode() == code
}

package awstrust

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// RoleLister is the one IAM call a live scan needs (iam:ListRoles).
type RoleLister interface {
	ListRoles(ctx context.Context, in *iam.ListRolesInput, opts ...func(*iam.Options)) (*iam.ListRolesOutput, error)
}

// RolesFromAWS lists every role in the account the credentials belong to.
func RolesFromAWS(ctx context.Context, profile, region string) ([]Role, error) {
	opts := []func(*config.LoadOptions) error{}
	if profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(profile))
	}
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("aws config: %w", err)
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	ident, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, fmt.Errorf("aws credentials: %w", err)
	}
	return ListRoles(ctx, iam.NewFromConfig(cfg), "aws:"+aws.ToString(ident.Account))
}

func ListRoles(ctx context.Context, client RoleLister, source string) ([]Role, error) {
	var out []Role
	p := iam.NewListRolesPaginator(client, &iam.ListRolesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("iam:ListRoles: %w", err)
		}
		for _, r := range page.Roles {
			doc := aws.ToString(r.AssumeRolePolicyDocument)
			raw, _ := json.Marshal(doc)
			role, ok, err := fromRecord(roleRecord{
				RoleName:                 aws.ToString(r.RoleName),
				Arn:                      aws.ToString(r.Arn),
				AssumeRolePolicyDocument: raw,
			}, source)
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, role)
			}
		}
	}
	return out, nil
}

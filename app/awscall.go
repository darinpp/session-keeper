package app

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// callerIdentity asks STS which role inst's profile signs in as, loading the
// profile afresh so the SDK refreshes the session's SSO token if it expired.
func callerIdentity(ctx context.Context, inst SSOInstance) (string, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithSharedConfigProfile(inst.Profile))
	if err != nil {
		return "", fmt.Errorf("load profile %s: %w", inst.Profile, err)
	}
	if cfg.Region == "" {
		cfg.Region = inst.Region
	}
	out, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", fmt.Errorf("get caller identity with profile %s: %w", inst.Profile, err)
	}
	return fmt.Sprintf("%s (profile %s)", roleName(aws.ToString(out.Arn)), inst.Profile), nil
}

// ssoRolePattern matches the role IAM Identity Center creates for a
// permission set, capturing the permission set's name.
var ssoRolePattern = regexp.MustCompile(`^AWSReservedSSO_(.+)_[0-9a-f]+$`)

// roleName returns the role or permission set name in an assumed-role ARN,
// or the ARN itself if it isn't one.
func roleName(arn string) string {
	_, rest, ok := strings.Cut(arn, ":assumed-role/")
	if !ok {
		return arn
	}
	role, _, _ := strings.Cut(rest, "/")
	if m := ssoRolePattern.FindStringSubmatch(role); m != nil {
		return m[1]
	}
	return role
}

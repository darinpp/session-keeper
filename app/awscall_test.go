package app

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRoleName_IdentityCenterRole(t *testing.T) {
	arn := "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_Wires-SWE_8b95c2a783cd1ed3/user@example.com"

	require.Equal(t, "Wires-SWE", roleName(arn))
}

func TestRoleName_OtherAssumedRole(t *testing.T) {
	require.Equal(t, "deployer", roleName("arn:aws:sts::111111111111:assumed-role/deployer/session"))
}

func TestRoleName_NotAnAssumedRole(t *testing.T) {
	arn := "arn:aws:iam::111111111111:user/alice"

	require.Equal(t, arn, roleName(arn))
}

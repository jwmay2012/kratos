#!/bin/sh
set -eu

# No Docker daemon or external database is needed for this build gate.
# The broader upstream suite remains a separate release acceptance step.
oidc_tests='Test(APIFlowSkipsBrowserSession|NativeIDTokenNonceCompatibility.*|MicrosoftNativeIDTokenVerification|GenericNativeIDTokenVerification|GoogleVerify|AppleVerify|VerifiedEmail.*)$'
listed=$(go test -tags sqlite ./selfservice/strategy/oidc -list "$oidc_tests")
for name in TestAPIFlowSkipsBrowserSession TestNativeIDTokenNonceCompatibility TestNativeIDTokenNonceCompatibilityStillRequiresValidClaims \
    TestMicrosoftNativeIDTokenVerification TestGenericNativeIDTokenVerification TestGoogleVerify TestAppleVerify \
    TestVerifiedEmailAutomaticLinking TestVerifiedEmailKnownOIDCThenSAML TestVerifiedEmailBrowserLinkingWaitsForMFA \
    TestVerifiedEmailManualLinkRecordsProof TestVerifiedEmailManualLinkOwnership TestVerifiedEmailManualHTTPProof \
    TestVerifiedEmailManualLinkRechecksOwnership TestVerifiedEmailManualLinkVerificationRollback TestVerifiedEmailExistingManualSSOProof \
    TestVerifiedEmailManualLinkRejectsRetiredProof TestVerifiedEmailManualLinkMigratesPassword \
    TestVerifiedEmailNativeTokenFlows TestVerifiedEmailErrorAnnotations \
    TestVerifiedEmailProviderAndExistingAccountMatrix TestVerifiedEmailExistingSSORecordsTrustedProof \
    TestVerifiedEmailGoogleAuthorityAndMalformedClaims; do
    printf '%s\n' "$listed" | grep -Fxq "$name" || {
        printf 'Required fork regression is missing: %s\n' "$name" >&2
        exit 1
    }
done

go test -p 2 -parallel 1 -tags sqlite -count=1 ./selfservice/strategy/oidc -run "$oidc_tests" -timeout 5m
go test -p 2 -parallel 1 -tags sqlite -count=1 ./selfservice/flow ./selfservice/flow/login ./selfservice/hook ./session ./x/redir -timeout 10m

recovery_tests='Test(Recovery(UnverifiedCredentials|RetirementRollback|RejectsPendingSettings|VerifiedInvalidTraits|PreventsPasswordMigration)|AdminStrategy)$'
listed=$(go test -tags sqlite ./selfservice/strategy/code -list "$recovery_tests")
for name in TestRecoveryUnverifiedCredentials TestRecoveryRetirementRollback TestRecoveryRejectsPendingSettings TestRecoveryVerifiedInvalidTraits TestRecoveryPreventsPasswordMigration TestAdminStrategy; do
    printf '%s\n' "$listed" | grep -Fxq "$name" || {
        printf 'Required fork regression is missing: %s\n' "$name" >&2
        exit 1
    }
done
go test -p 2 -parallel 1 -tags sqlite -count=1 ./selfservice/strategy/code -run "$recovery_tests" -timeout 3m
go test -p 2 -parallel 1 -tags sqlite -count=1 ./selfservice/flow/settings -timeout 5m

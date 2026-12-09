package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/VITObelgium/fakes3pp/aws/credentials"
	"github.com/VITObelgium/fakes3pp/aws/service/sts/session"
	"github.com/VITObelgium/fakes3pp/presign"
	"github.com/VITObelgium/fakes3pp/server"
	"github.com/VITObelgium/fakes3pp/testutils"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	smithymiddleware "github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

var testPolicyPutOnlyARN = "arn:aws:iam::000000000000:role/PutOnly"

// Allows writing anywhere but reading nothing. A copy must not be usable to read data.
var testPolicyPutOnly = `{
	"Version": "2012-10-17",
	"Statement": [
		{
			"Effect": "Allow",
			"Action": "s3:PutObject",
			"Resource": "*"
		}
	]
}`

var testPolicyCopyTeamFileOnlyARN = "arn:aws:iam::000000000000:role/CopyTeamFileOnly"

// Allows reading everything but only writing copies of the team file.
var testPolicyCopyTeamFileOnly = fmt.Sprintf(`{
	"Version": "2012-10-17",
	"Statement": [
		{
			"Effect": "Allow",
			"Action": "s3:GetObject",
			"Resource": "*"
		},
		{
			"Effect": "Allow",
			"Action": "s3:PutObject",
			"Resource": "*",
			"Condition": {
				"StringEquals": {
					"s3:x-amz-copy-source": "%s/%s"
				}
			}
		}
	]
}`, testingBucketNameBackenddetails, testTeamFile)

func copyTestBucketObject(t testing.TB, region, srcKey, dstKey string, creds aws.CredentialsProvider, s3server server.Serverable) smithy.APIError {
	client := testutils.GetTestClientS3(t, region, creds, s3server)
	copySource := fmt.Sprintf("%s/%s", testingBucketNameBackenddetails, srcKey)
	_, err := client.CopyObject(context.TODO(), &s3.CopyObjectInput{
		Bucket:     &testingBucketNameBackenddetails,
		Key:        &dstKey,
		CopySource: &copySource,
	})
	if err != nil {
		var oe smithy.APIError
		if !errors.As(err, &oe) {
			t.Fatalf("Could not convert smithy error: %s", err)
		}
		return oe
	}
	return nil
}

func getCopyTestCreds(t *testing.T, roleArn string, getSignedToken func(string, time.Duration, session.AWSSessionTags) string, stsServer server.Serverable) *credentials.AWSCredentials {
	token := getSignedToken("mySubject", time.Minute*20, session.AWSSessionTags{PrincipalTags: map[string][]string{"org": {"a"}}})
	return credentials.FromAwsFormat(getCredentialsFromTestStsProxy(t, token, "my-session", roleArn, stsServer, nil))
}

func TestCopyObjectIsProxiedAndSourceIsLogged(t *testing.T) {
	tearDown, getSignedToken, stsServer, s3Server := testingFixture(t)
	defer tearDown()
	creds := getCopyTestCreds(t, testPolicyAllowAllInRegion1ARN, getSignedToken, stsServer)
	teardownLog, getCapturedStructuredLogEntries := testutils.CaptureStructuredLogsFixture(t, slog.LevelInfo, nil)
	defer teardownLog()

	//WHEN copying the region file
	dstKey := "copies/region.txt"
	if err := copyTestBucketObject(t, testRegion1, testingRegionTxtObjectKey, dstKey, creds, s3Server); err != nil {
		t.Fatalf("Copy should have succeeded but got %s", err)
	}

	//THEN the copy has the content of the source
	content, err := getTestBucketObjectContent(t, testRegion1, dstKey, creds, s3Server)
	if err != nil {
		t.Fatalf("Could not get copied object: %s", err)
	}
	if content != testRegion1 {
		t.Errorf("Copied content %q, expected %q", content, testRegion1)
	}

	//THEN the access log has the copy operation with its source
	logEntries := getCapturedStructuredLogEntries()
	var copyEntry testutils.StructuredLogEntry
	for _, e := range logEntries.GetEntriesWithMsg(t, "Request end") {
		if op, ok := e["Operation"]; ok && op == "CopyObject" {
			copyEntry = e
		}
	}
	if copyEntry == nil {
		t.Fatal("No CopyObject access log entry found")
	}
	s3Group, ok := copyEntry["s3"].(map[string]any)
	if !ok {
		t.Fatalf("No s3 group in access log entry: %v", copyEntry)
	}
	s3Fields := testutils.StructuredLogEntry(s3Group)
	expected := map[string]string{
		"Bucket":           testingBucketNameBackenddetails,
		"CopySourceBucket": testingBucketNameBackenddetails,
		"CopySourceKey":    testingRegionTxtObjectKey,
	}
	for field, want := range expected {
		if got := s3Fields.GetStringField(t, field); got != want {
			t.Errorf("access log s3.%s = %q, want %q", field, got, want)
		}
	}
	if _, ok := s3Group["CopySourceVersionId"]; ok {
		t.Error("CopySourceVersionId should not be logged when no version is requested")
	}
}

func TestCopyObjectRequiresReadAccessOnSource(t *testing.T) {
	tearDown, getSignedToken, stsServer, s3Server := testingFixture(t)
	defer tearDown()
	creds := getCopyTestCreds(t, testPolicyPutOnlyARN, getSignedToken, stsServer)

	err := copyTestBucketObject(t, testRegion1, testTeamFile, "copies/stolen.txt", creds, s3Server)
	if err == nil || err.ErrorCode() != "AccessDenied" {
		t.Errorf("Expected AccessDenied when copying without read access on the source, got %v", err)
	}
}

func TestCopyObjectCopySourceConditionIsEnforced(t *testing.T) {
	tearDown, getSignedToken, stsServer, s3Server := testingFixture(t)
	defer tearDown()
	creds := getCopyTestCreds(t, testPolicyCopyTeamFileOnlyARN, getSignedToken, stsServer)

	if err := copyTestBucketObject(t, testRegion1, testTeamFile, "copies/team.txt", creds, s3Server); err != nil {
		t.Errorf("Copy of allowed source should have succeeded but got %s", err)
	}
	err := copyTestBucketObject(t, testRegion1, testingRegionTxtObjectKey, "copies/region2.txt", creds, s3Server)
	if err == nil || err.ErrorCode() != "AccessDenied" {
		t.Errorf("Expected AccessDenied when copy source does not match condition, got %v", err)
	}
}

func TestCopyObjectWithPresignedUrlIsRejected(t *testing.T) {
	tearDown, getSignedToken, stsServer, s3Server := testingFixture(t)
	defer tearDown()
	token := getSignedToken("mySubject", time.Minute*20, session.AWSSessionTags{PrincipalTags: map[string][]string{"org": {"a"}}})
	creds := getCredentialsFromTestStsProxy(t, token, "my-session", testPolicyAllowAllARN, stsServer, nil)

	url := fmt.Sprintf("%s%s/copies/presigned.txt", testutils.GetTestServerUrl(s3Server), testingBucketNameBackenddetails)
	req, err := http.NewRequest(http.MethodPut, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	signedUri, _, err := presign.PreSignRequestWithCreds(context.Background(), req, 300, time.Now(), creds, testRegion1)
	if err != nil {
		t.Fatal(err)
	}
	putReq, err := http.NewRequest(http.MethodPut, signedUri, nil)
	if err != nil {
		t.Fatal(err)
	}
	putReq.Header.Set("X-Amz-Copy-Source", fmt.Sprintf("%s/%s", testingBucketNameBackenddetails, testTeamFile))
	resp, err := testutils.BuildUnsafeHttpClientThatTrustsAnyCert(t).Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("Expected 403 for presigned copy, got %d", resp.StatusCode)
	}
}

// Unsigned headers survive authentication, so a copy source added to a signed PUT after signing must be rejected.
func TestCopySourceAddedAfterSigningIsRejected(t *testing.T) {
	tearDown, getSignedToken, stsServer, s3Server := testingFixture(t)
	defer tearDown()
	creds := getCopyTestCreds(t, testPolicyAllowAllARN, getSignedToken, stsServer)
	client := testutils.GetTestClientS3(t, testRegion1, creds, s3Server)

	addCopySourceAfterSigning := func(stack *smithymiddleware.Stack) error {
		return stack.Finalize.Add(smithymiddleware.FinalizeMiddlewareFunc("tamper",
			func(ctx context.Context, in smithymiddleware.FinalizeInput, next smithymiddleware.FinalizeHandler) (smithymiddleware.FinalizeOutput, smithymiddleware.Metadata, error) {
				if req, ok := in.Request.(*smithyhttp.Request); ok {
					req.Header.Set("X-Amz-Copy-Source", fmt.Sprintf("%s/%s", testingBucketNameBackenddetails, testTeamFile))
				}
				return next.HandleFinalize(ctx, in)
			}), smithymiddleware.After)
	}
	key := "copies/tampered.txt"
	_, err := client.PutObject(context.TODO(), &s3.PutObjectInput{
		Bucket: &testingBucketNameBackenddetails,
		Key:    &key,
	}, s3.WithAPIOptions(addCopySourceAfterSigning))
	var oe smithy.APIError
	if !errors.As(err, &oe) || oe.ErrorCode() != "AccessDenied" {
		t.Errorf("Expected AccessDenied for unsigned copy source, got %v", err)
	}
}

func TestCopyObjectWithMalformedSourceIsBadRequest(t *testing.T) {
	tearDown, getSignedToken, stsServer, s3Server := testingFixture(t)
	defer tearDown()
	creds := getCopyTestCreds(t, testPolicyAllowAllARN, getSignedToken, stsServer)

	err := copyTestBucketObject(t, testRegion1, "", "copies/malformed.txt", creds, s3Server)
	if err == nil || err.ErrorCode() != "InvalidArgument" {
		t.Errorf("Expected InvalidArgument for malformed copy source, got %v", err)
	}
}

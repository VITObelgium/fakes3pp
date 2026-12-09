package s3

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/VITObelgium/fakes3pp/aws/service/iam"
	"github.com/VITObelgium/fakes3pp/aws/service/iam/actionnames"
	"github.com/VITObelgium/fakes3pp/aws/service/s3/api"
	"github.com/VITObelgium/fakes3pp/aws/service/s3/interfaces"
	"github.com/VITObelgium/fakes3pp/requestctx"
	"github.com/VITObelgium/fakes3pp/usererror"
	"github.com/micahhausler/aws-iam-policy/policy"
)

func makeS3BucketArn(bucketName string) string {
	return fmt.Sprintf("arn:aws:s3:::%s", bucketName)
}

func makeS3ObjectArn(bucketName, objectKey string) string {
	return fmt.Sprintf("%s/%s", makeS3BucketArn(bucketName), objectKey)
}

func getS3ObjectFromRequest(req *http.Request, vhi interfaces.VirtualHosterIdentifier) (bucketName string, objectKey string, err error) {
	if vhi.IsVirtualHostingRequest(req) {
		return "", "", errors.New("virtual hosting not supported try path-style request")
	} else {
		//Path-style request
		if !strings.HasPrefix(req.URL.Path, "/") {
			return "", "", fmt.Errorf("request uri did not start with '/': %s", req.RequestURI)
		}
		string_parts := strings.Split(req.URL.Path[1:], "/")
		bucketName = string_parts[0]
		objectKey := strings.Join(string_parts[1:], "/")
		return bucketName, objectKey, nil
	}
}

func getS3BucketFromRequest(req *http.Request, vhi interfaces.VirtualHosterIdentifier) (bucketName string, err error) {
	bucketName, _, err = getS3ObjectFromRequest(req, vhi)
	if err != nil {
		return "", err
	}
	if bucketName == "" {
		return "", errors.New("bucket name was empty")
	}
	return bucketName, nil
}

const headerCopySource = "X-Amz-Copy-Source"

// Parse the x-amz-copy-source header which has the form [/]bucket/key[?versionId=id] with a URL-encoded key.
// Errors are user errors as they are caused by invalid client input.
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html#API_CopyObject_RequestSyntax
func getCopySourceFromRequest(req *http.Request) (bucket, key, versionId string, err error) {
	raw := req.Header.Get(headerCopySource)
	invalid := func(msg string) error {
		return usererror.New(fmt.Errorf("invalid copy source %q: %s", raw, msg), "Invalid copy source: "+msg)
	}
	path, query, hasQuery := strings.Cut(raw, "?")
	if hasQuery {
		q, err := url.ParseQuery(query)
		if err != nil {
			return "", "", "", invalid("query cannot be parsed")
		}
		versionId = q.Get("versionId")
		if versionId == "" || len(q) != 1 {
			return "", "", "", invalid("only a non-empty versionId query parameter is supported")
		}
	}
	path, err = url.PathUnescape(path)
	if err != nil {
		return "", "", "", invalid("bad URL encoding")
	}
	path = strings.TrimPrefix(path, "/")
	if strings.HasPrefix(path, "arn:") {
		return "", "", "", invalid("access point copy sources are not supported")
	}
	bucket, key, _ = strings.Cut(path, "/")
	if bucket == "" || key == "" {
		return "", "", "", invalid("must be of the form bucket/key")
	}
	return bucket, key, versionId, nil
}

// Buid a new IAM action based out of an HTTP Request. The IAM action should resemble the required
// Permissions. The api_action is passed in as a string argument
func newIamActionsFromS3Request(api_action api.S3Operation, req *http.Request, session *iam.PolicySessionData, vhi interfaces.VirtualHosterIdentifier) (actions []iam.IAMAction, err error) {
	var bucket, key string
	defer func() {
		requestctx.AddAccessLogInfo(req, "s3", slog.String(L_BUCKET, bucket))
	}()
	actions = []iam.IAMAction{}
	switch api_action {
	// https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html
	case api.PutObject, api.CreateMultipartUpload, api.CompleteMultipartUpload, api.UploadPart:
		bucket, key, err = getS3ObjectFromRequest(req, vhi)
		if err != nil {
			return nil, err
		}
		a := iam.NewIamAction(
			actionnames.IAMActionS3PutObject,
			makeS3ObjectArn(bucket, key),
			session,
		)
		actions = append(actions, a)
	// Copies need write permission on the destination and read permission on the source
	// https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html#API_CopyObject_RequestSyntax
	case api.CopyObject, api.UploadPartCopy:
		bucket, key, err = getS3ObjectFromRequest(req, vhi)
		if err != nil {
			return nil, err
		}
		var srcBucket, srcKey, srcVersionId string
		srcBucket, srcKey, srcVersionId, err = getCopySourceFromRequest(req)
		if err != nil {
			return nil, err
		}
		srcLogAttrs := []slog.Attr{slog.String(L_COPY_SOURCE_BUCKET, srcBucket), slog.String(L_COPY_SOURCE_KEY, srcKey)}
		srcAction := actionnames.IAMActionS3GetObject
		if srcVersionId != "" {
			srcAction = actionnames.IAMActionS3GetObjectVersion
			srcLogAttrs = append(srcLogAttrs, slog.String(L_COPY_SOURCE_VERSION_ID, srcVersionId))
		}
		requestctx.AddAccessLogInfo(req, "s3", srcLogAttrs...)
		dst := iam.NewIamAction(
			actionnames.IAMActionS3PutObject,
			makeS3ObjectArn(bucket, key),
			session,
		).AddContext(
			map[string]*policy.ConditionValue{
				actionnames.IAMConditionS3CopySource: policy.NewConditionValueString(true, srcBucket+"/"+srcKey),
			},
		)
		src := iam.NewIamAction(
			srcAction,
			makeS3ObjectArn(srcBucket, srcKey),
			session,
		)
		if srcVersionId != "" {
			src = src.AddContext(map[string]*policy.ConditionValue{
				actionnames.IAMConditionS3VersionId: policy.NewConditionValueString(true, srcVersionId),
			})
		}
		actions = append(actions, dst, src)
	case api.GetObject, api.HeadObject:
		bucket, key, err = getS3ObjectFromRequest(req, vhi)
		if err != nil {
			return nil, err
		}
		a := iam.NewIamAction(
			actionnames.IAMActionS3GetObject,
			makeS3ObjectArn(bucket, key),
			session,
		)
		actions = append(actions, a)
	case api.ListObjectsV2, api.ListObjects:
		bucket, _, err = getS3ObjectFromRequest(req, vhi)
		if err != nil {
			return nil, err
		}
		a := iam.NewIamAction(
			actionnames.IAMActionS3ListBucket,
			makeS3BucketArn(bucket),
			session,
		).AddContext(
			map[string]*policy.ConditionValue{
				actionnames.IAMConditionS3Prefix: policy.NewConditionValueString(true, req.URL.Query().Get("prefix")),
			},
		)
		actions = append(actions, a)
	case api.AbortMultipartUpload:
		bucket, key, err = getS3ObjectFromRequest(req, vhi)
		if err != nil {
			return nil, err
		}
		a := iam.NewIamAction(
			actionnames.IAMActionS3AbortMultipartUpload,
			makeS3ObjectArn(bucket, key),
			session,
		)
		actions = append(actions, a)
	case api.ListBuckets:
		a := iam.NewIamAction(
			actionnames.IAMActionS3ListAllMyBuckets,
			"*", //Can only be granted on *
			session,
		)
		actions = append(actions, a)
	default:
		return nil, errors.New("cannot get IAM actions due to unsupported api action")
	}
	return actions, nil
}

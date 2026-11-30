package s3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/VITObelgium/fakes3pp/aws/service/s3/api"
	"github.com/VITObelgium/fakes3pp/aws/service/s3/interfaces"
	"github.com/VITObelgium/fakes3pp/constants"
	"github.com/VITObelgium/fakes3pp/presign"
	"github.com/VITObelgium/fakes3pp/requestctx"
	"github.com/VITObelgium/fakes3pp/usererror"
	"github.com/VITObelgium/fakes3pp/utils"
)

type requesterFunc func(*http.Request) (*http.Response, error)

// A handler builder builds http handlers
type handlerBuilder struct {
	//How proxying is done to the backend
	proxyFunc func(context.Context, http.ResponseWriter, *http.Request, string, interfaces.BackendManager, requesterFunc, interfaces.CORSHandler)

	//Function that performs the actual upstream request.
	requester requesterFunc
}

var handlerBuilderToJustProxy interfaces.HandlerBuilderI = handlerBuilder{proxyFunc: justProxy, requester: defaultRequester}

func getS3Action(r *http.Request) api.S3Operation {
	action, actionOk := requestctx.GetOperation(r).(api.S3Operation)
	if !actionOk {
		slog.WarnContext(r.Context(), "Could not get operation for authorization")
		action = api.UnknownOperation
	}
	return action
}

func (hb handlerBuilder) Build(backendManager interfaces.BackendManager, corsHandler interfaces.CORSHandler) http.HandlerFunc {
	if backendManager == nil {
		panic("This is a programming mistake and server should not even start.")
	}
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		targetRegion, err := requestctx.GetTargetRegion(r)
		if err != nil {
			writeS3ErrorResponse(ctx, w, ErrS3InternalError, errors.New("could not get target region from requestctx"))
			return
		}
		hb.proxyFunc(ctx, w, r, targetRegion, backendManager, hb.requester, corsHandler)
	}
}

// proxyHTTPClient is a package-level shared client reused for all upstream
// requests. A single client avoids per-request allocation and GC pressure at
// high concurrency, and allows the connection pool to be shared across all
// concurrent proxy goroutines.
//
// MaxIdleConnsPerHost is raised to 100 (default: 2) because a proxy sends many
// concurrent requests to a small set of backend hosts and needs a warm pool to
// avoid constant TCP/TLS handshake overhead.
//
// A dedicated Transport is used instead of http.DefaultTransport to avoid
// interference with the TLS config mutation in the health-check path.
var proxyHTTPClient = &http.Client{
	Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	},
}

func defaultRequester(r *http.Request) (*http.Response, error) {
	return proxyHTTPClient.Do(r) // #nosec G704 -- proxy forwards only after reTargetRequest points to configured backend endpoints
}

func justProxy(ctx context.Context, w http.ResponseWriter, r *http.Request, targetBackendId string, backendManager interfaces.BackendManager,
	requester requesterFunc, corsHandler interfaces.CORSHandler) {
	// Must be determined before re-targeting as that rewrites the URL to the backend.
	bucket := requestctx.GetAccessLogStringInfo(r, "s3", L_BUCKET)
	objectKey, hasObjectKey := getObjectKeyForFilter(r, bucket)
	err := reTargetRequest(ctx, r, targetBackendId, backendManager)
	if err == errInvalidBackendErr {
		slog.WarnContext(ctx, "Invalid region was specified in the request", "error", err, "backendId", targetBackendId)
		writeS3ErrorResponse(ctx, w, ErrS3InvalidRegion, nil)
		return
	} else if err != nil {
		slog.ErrorContext(ctx, "Could not re-target request with permanent credentials", "error", err, "backendId", targetBackendId)
		writeS3ErrorResponse(ctx, w, ErrS3InternalError, nil)
		return
	}
	selCtx := buildCredentialSelectionContext(r, targetBackendId)
	creds, selectedRule, err := backendManager.SelectBackendCredentials(targetBackendId, selCtx)
	if err != nil {
		if errors.Is(err, ErrNoMatchingCredentialRule) {
			slog.InfoContext(ctx, "No matching credential rule for request", "backendId", targetBackendId)
			writeS3ErrorResponse(ctx, w, ErrS3AccessDenied, nil)
			return
		}
		slog.ErrorContext(ctx, "Could not select credentials for request", "error", err, "backendId", targetBackendId)
		writeS3ErrorResponse(ctx, w, ErrS3InternalError, nil)
		return
	}
	slog.DebugContext(ctx, "Selected credential rule", "rule", selectedRule, "backendId", targetBackendId)
	if selectedRule != "_legacy_default" && selectedRule != "default" {
		requestctx.AddAccessLogInfo(r, "s3", slog.String("CredRule", selectedRule))
	}
	if hasObjectKey {
		op, _ := requestctx.GetOperation(r).(api.S3Operation)
		if ruleName, matched := backendManager.MatchRequestFilter(targetBackendId, bucket, objectKey, op); matched {
			writeFilteredResponse(ctx, w, r, ruleName, bucket, targetBackendId, backendManager, corsHandler)
			return
		}
	}
	payloadHash := r.Header.Get(constants.AmzContentSHAKey)
	if payloadHash == "STREAMING-UNSIGNED-PAYLOAD-TRAILER" {
		if !backendManager.HasCapability(targetBackendId, interfaces.S3CapabilityStreamingUnsignedPayloadTrailer) {
			slog.InfoContext(
				r.Context(),
				"STREAMING-UNSIGNED-PAYLOAD-TRAILER for unsupported backend",
				"backendId", targetBackendId,
			)
			writeS3ErrorResponse(
				ctx,
				w,
				ErrS3InternalError,
				usererror.New(
					errors.New("unsupported encryption to be implemented so giving internal error to user"),
					`We do not support STREAMING-UNSIGNED-PAYLOAD-TRAILER yet.
					For details or to upvote see https://github.com/VITObelgium/fakes3pp/issues/27
					`),
			)
			return
		}
	}
	//Browsers or even malicious people can use a presigned url and add headers to the request
	//during signing we should only sign what was signed in the original signature or what we have added.
	reinstantiateHeaders, err := presign.TemporaryRemoveUntrustedHeaders(r)
	if err != nil {
		slog.ErrorContext(ctx, "Issue removing signed headers", "error", err)
		writeS3ErrorResponse(ctx, w, ErrS3InternalError, nil)
		return
	}
	slog.DebugContext(ctx, "Headers before signing", "headers", r.Header)
	err = presign.SignWithCreds(ctx, r, creds, targetBackendId)
	if err != nil {
		slog.ErrorContext(ctx, "Could not sign request with permanent credentials", "error", err, "backendId", targetBackendId)
		writeS3ErrorResponse(ctx, w, ErrS3InternalError, nil)
		return
	}
	reinstantiateHeaders(r)
	slog.DebugContext(ctx, "Going to perform request", "method", r.Method, "host", r.Host, "url", r.URL, "headers", r.Header)
	resp, err := requester(r)
	if err != nil {
		requestctx.SetUpstreamHTTPStatus(r, requestctx.UpstreamStatusTransportError)
		var upstreamResponse string
		if resp != nil && resp.Body != nil {
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				upstreamResponse = fmt.Sprintf("Could not read upstream error due to: %s", err.Error())
			} else {
				upstreamResponse = string(b)
			}
		}
		slog.InfoContext(ctx, "Error making request", "error", err, "upstreamResponse", upstreamResponse)
		writeS3ErrorResponse(ctx, w, ErrS3UpstreamError, err)
		return
	}
	defer utils.Close(resp.Body, "justProxy upstream response body", ctx)
	requestctx.SetUpstreamHTTPStatus(r, resp.StatusCode)

	if resp.StatusCode != http.StatusForbidden {
		corsHandler.SetHeaders(w, requestctx.GetAccessLogStringInfo(r, "s3", L_BUCKET), targetBackendId, backendManager)
	}

	slog.DebugContext(ctx, "Response status", "status", resp.StatusCode)
	for hk, hvs := range resp.Header {
		for _, hv := range hvs {
			w.Header().Add(hk, hv)
		}
	}
	w.WriteHeader(resp.StatusCode)
	i, err := io.Copy(w, resp.Body)
	if err != nil {
		slog.ErrorContext(ctx, "Context had error", "error", err, "context_error", ctx.Err())
	} else {
		slog.DebugContext(ctx, "End of proxying", "bytes", i, "error", err, "status", resp.Status, "headers", resp.Header, "trailer", r.Trailer)
	}
}

// getObjectKeyForFilter returns the decoded object key of a path-style request for the given
// bucket. It returns false when no key can be derived (e.g. virtual-hosted request or
// bucket-level request) in which case request filters are not applied.
func getObjectKeyForFilter(r *http.Request, bucket string) (string, bool) {
	if bucket == "" || r.URL == nil {
		return "", false
	}
	key, found := strings.CutPrefix(r.URL.Path, "/"+bucket+"/")
	if !found || key == "" {
		return "", false
	}
	return key, true
}

// writeFilteredResponse answers a request that matched a request filter as if the object
// does not exist, without contacting the upstream backend.
func writeFilteredResponse(ctx context.Context, w http.ResponseWriter, r *http.Request, ruleName, bucket, targetBackendId string,
	backendManager interfaces.BackendManager, corsHandler interfaces.CORSHandler) {
	requestctx.SetUpstreamHTTPStatus(r, requestctx.UpstreamStatusFiltered)
	requestctx.AddAccessLogInfo(r, "s3", slog.String("FilterRule", ruleName))
	corsHandler.SetHeaders(w, bucket, targetBackendId, backendManager)
	if r.Method == http.MethodHead {
		// HEAD responses carry no body
		requestctx.SetErrorCode(ctx, ErrS3NoSuchKey)
		w.WriteHeader(s3ErrCodes.ToS3Err(ErrS3NoSuchKey).HTTPStatusCode)
		return
	}
	writeS3ErrorResponse(ctx, w, ErrS3NoSuchKey, nil)
}

// Take a request that is signed but strip signature and point it to new target.
// Drop the old signature (Authorization header)
// Adapt Host to the new target
// We also have to clear RequestURI and set URL appropriately as explained in
// https://stackoverflow.com/questions/19595860/http-request-requesturi-field-when-making-request-in-go
func reTargetRequest(ctx context.Context, r *http.Request, backendId string, backendResolver interfaces.BackendLocator) error {
	// Old signature
	r.Header.Del("Authorization")
	// Old session token
	r.Header.Del(constants.AmzSecurityTokenKey)
	r.Header.Del("Host")
	endpoint, err := backendResolver.GetBackendEndpoint(backendId)
	if err != nil {
		return err
	}
	r.Header.Add("Host", endpoint.GetHost())
	r.Host = endpoint.GetHost()
	origRawQuery := r.URL.RawQuery
	slog.DebugContext(ctx, "Stored orig RawQuery", "raw_query", origRawQuery)

	u, err := url.Parse(fmt.Sprintf("%s%s", endpoint.GetBaseURI(), r.RequestURI))
	if err != nil {
		return err
	}
	r.RequestURI = ""
	r.RemoteAddr = ""
	r.URL = u

	r.URL.RawQuery = origRawQuery
	slog.DebugContext(ctx, "RawQuery that is put in place", "raw_query", r.URL.RawQuery)
	return nil
}

// buildCredentialSelectionContext assembles the CredentialSelectionContext for the
// current request from data already cached in requestctx (no extra JWT parsing).
func buildCredentialSelectionContext(r *http.Request, targetRegion string) CredentialSelectionContext {
	akid, _ := requestctx.GetRequestAccessKeyID(r)

	selData, err := requestctx.GetCredentialSelectionData(r)
	if err != nil {
		// Fallback: empty selection data — only AKID and region will be available
		// for matching. This can happen for requests without a session token
		return CredentialSelectionContext{
			RequestAccessKeyID: akid,
			RequestedRegion:    targetRegion,
		}
	}
	return CredentialSelectionContext{
		RequestAccessKeyID: akid,
		RequestedRegion:    targetRegion,
		ClaimsSubject:      selData.ClaimsSubject,
		ClaimsIssuer:       selData.ClaimsIssuer,
		PrincipalTags:      selData.PrincipalTags,
	}
}

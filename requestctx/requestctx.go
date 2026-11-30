package requestctx

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/VITObelgium/fakes3pp/requestctx/authtypes"
	"github.com/google/uuid"
)

type LogAttrs []slog.Attr

type RequestCtx struct {
	//A request ID which is used to correlate log entries to a request. Each request gets a random ID
	//which will be most likely a globally unique ID. The Requester could however chose a Request ID
	//in case they want to do multiple requests with a single ID (e.g. for troubleshooting).
	RequestID string

	//Request information available at the start
	//  - Time "The time at which the request was received; these dates and times are in Coordinated Universal Time (UTC). The format, using strftime() terminology, is as follows: [%d/%b/%Y:%H:%M:%S %z]"
	Time time.Time

	//  - Remote IP "The apparent IP address of the requester. Intermediate proxies and firewalls might obscure the actual IP address of the machine that's making the request."
	RemoteIP string

	//  - Request-URI: The Request-URI part of the HTTP request message
	RequestURI string

	//  - Referer: The value of the HTTP Referer header, if present. HTTP user-agents (for example, browsers) typically set this header to the URL of the linking or embedding page when making a request.
	Referer string

	//  - User-Agent: The value of the HTTP User-Agent header.
	UserAgent string

	//  - Host Header
	Host string

	//  - HTTP Status: The numeric HTTP status code of the response
	HTTPStatus int

	// Status as reported by the upstream service
	//   0 means nothing received from upstream (e.g. error before sending upstream)
	//  -1 (UpstreamStatusTransportError) means error encountered when performing request to upstream (while not receiving status from upstream)
	//  -2 (UpstreamStatusFiltered) means the proxy answered itself because a request filter matched
	//  >0 means the status code as how it was send from the upstream
	UpstreamHTTPStatus int

	//  - Bytes Sent: The number of response bytes sent, excluding HTTP protocol overhead, or - if zero.
	BytesSent uint64

	//  - Bytes Received: The number of request bytes received excluding HTTP protocol overhead, or - if zero.
	BytesReceived uint64

	//Miscelaneous info for logging these are grouped and can contain all kind of info for example:
	// -> Request info (See S3 access log for inspiration)
	//  - Target "The backend used by the proxy"
	//  - Bucket "The name of the bucket that the request was processed against."
	//  - Key: The Key (object name) part of the request (-) if none
	//  - Operation: the type of action that was performed
	//  - Error Code: The S3 Error response or - if no error occured
	//  - Requester: The ARN used by the requester (e.g. role ARN)
	//  - Authentication Type: AuthHeader for authentication headers, QueryString for query string (presigned URL), or a -
	accessLogAttrs map[string]LogAttrs

	//miscData to track data that is set by certain middleware and consumed by
	//other middleware.
	data map[string]any

	//The API operation
	Operation fmt.Stringer

	//Session token
	SessionToken string // #nosec G117 -- request context intentionally stores the validated session token for downstream authz

	//Target region
	TargetRegion string

	//The Error that was encountered
	Error fmt.Stringer

	//AuthType
	AuthType authtypes.AuthType

	//SignedHeaders
	SignedHeaders []string

	// RequestAccessKeyID is the AKID the caller used to sign the incoming request.
	// Stored here so downstream middleware (e.g. credential selection) can use it
	// without re-parsing the Authorization header.
	RequestAccessKeyID string

	// CredentialSelectionData caches the parsed token claims and tags that are needed
	// for credential rule selection. Populated once by the authn middleware so that
	// neither authz nor credential selection need to re-parse the JWT.
	CredentialSelectionData *CredentialSelectionData
}

func (c *RequestCtx) AddAccessLogInfo(groupName string, attrs ...slog.Attr) {
	existing_group, ok := c.accessLogAttrs[groupName]
	if !ok {
		existing_group = []slog.Attr{}
	}
	c.accessLogAttrs[groupName] = append(existing_group, attrs...)
}

// Get a string entry that was added to the access log info if it exists
// Return an empty string if nothing was added
func (c *RequestCtx) GetAccessLogStringInfo(groupName, entryName string) string {
	existing_group, ok := c.accessLogAttrs[groupName]
	if !ok {
		return ""
	}
	for _, attr := range existing_group {
		if attr.Key == entryName {
			if attr.Value.Kind() == slog.KindString {
				return attr.Value.String()
			} else {
				slog.Warn("Expected string, got kind %s for %v", attr.Value.Kind().String(), attr)
				return ""
			}
		}
	}
	return ""
}

func GetAccessLogStringInfo(r *http.Request, groupName, entryName string) string {
	if rCtx := get(r); rCtx != nil {
		return rCtx.GetAccessLogStringInfo(groupName, entryName)
	}
	slog.Warn( // #nosec G706 -- structured logging of diagnostic request metadata
		"Attempting to GetAccessLogStringInfo without existing request context",
		"request", r,
		"groupName", groupName,
		"entryName", entryName,
	)
	return ""
}

func SetAuthType(r *http.Request, authType authtypes.AuthType) {
	if rCtx := get(r); rCtx != nil {
		if rCtx.AuthType != authtypes.AuthTypeUnknown {
			if rCtx.AuthType == authType {
				return
			}
			slog.WarnContext(r.Context(), "Overriding auth typethis should not happen", "Old authType", rCtx.AuthType, "New authType", authType)
		}
		rCtx.AuthType = authType
		return
	}
	slog.Error( // #nosec G706 -- structured logging of diagnostic request metadata
		"Attempting to set AuthType without existing request context",
		"request", r,
		"AuthType", authType,
	)
}
func GetAuthType(r *http.Request) (authtypes.AuthType, error) {
	if rCtx := get(r); rCtx != nil {
		return rCtx.AuthType, nil
	}
	return authtypes.AuthTypeUnknown, errors.New("no authType stored in requestctx")
}

func SetSignedHeaders(r *http.Request, signedHeaders []string) {
	if rCtx := get(r); rCtx != nil {
		if rCtx.SignedHeaders != nil {
			if reflect.DeepEqual(rCtx.SignedHeaders, signedHeaders) {
				return
			}
			slog.WarnContext(r.Context(), "Overriding signedheaders should not happen", "Old", rCtx.SignedHeaders, "New", signedHeaders)
		}
		rCtx.SignedHeaders = signedHeaders
		return
	}
	slog.Error( // #nosec G706 -- structured logging of diagnostic request metadata
		"Attempting to set Signed Headers without existing request context",
		"request", r,
		"SignedHeaders", signedHeaders,
	)
}

func GetSignedHeaders(r *http.Request) ([]string, error) {
	if rCtx := get(r); rCtx != nil {
		return rCtx.SignedHeaders, nil
	}
	return nil, errors.New("no signedHeaders stored in requestctx")
}

func SetTargetRegion(r *http.Request, region string) {
	if rCtx := get(r); rCtx != nil {
		if rCtx.TargetRegion != "" {
			if rCtx.TargetRegion == region {
				return
			}
			slog.WarnContext(r.Context(), "Overriding target region this should not happen", "Old region", rCtx.TargetRegion, "New region", region)
		}
		rCtx.TargetRegion = region
		return
	}
	slog.Error( // #nosec G706 -- structured logging of diagnostic request metadata
		"Attempting to set Region without existing request context",
		"request", r,
		"TargetRegion", region,
	)
}

func GetTargetRegion(r *http.Request) (string, error) {
	if rCtx := get(r); rCtx != nil {
		return rCtx.TargetRegion, nil
	}
	return "", errors.New("no target region stored in requestctx")
}

func SetSessionToken(r *http.Request, token string) {
	if rCtx := get(r); rCtx != nil {
		if rCtx.SessionToken != "" {
			if rCtx.SessionToken == token {
				return
			}
			slog.WarnContext(r.Context(), "Overriding SessionToken this should not happen", "Old token", rCtx.SessionToken, "New token", token)
		}
		rCtx.SessionToken = token
		return
	}
	slog.Error( // #nosec G706 -- structured logging of diagnostic request metadata
		"Attempting to set SessionToken without existing request context",
		"request", r,
		"session token", token,
	)
}

func SetErrorCode(ctx context.Context, errorCode fmt.Stringer) {
	rCtx, ok := FromContext(ctx)
	if !ok || rCtx == nil {
		slog.ErrorContext(
			ctx,
			"Attempting to set errorCode without existing request context",
			"error code", errorCode,
		)
		return
	}
	if rCtx.Error != noError {
		slog.WarnContext(ctx, "Overriding Error this should not happen", "Old error", rCtx.Error, "New error", errorCode)
	}
	rCtx.Error = errorCode
}

func GetSessionToken(r *http.Request) (string, error) {
	if rCtx := get(r); rCtx != nil {
		return rCtx.SessionToken, nil
	}
	return "", errors.New("no session token stored in requestctx")
}

// CredentialSelectionData holds the token-derived values needed to evaluate
// backend credential selection rules. It is populated once by the authn middleware.
type CredentialSelectionData struct {
	// ClaimsSubject is the "sub" JWT claim from the validated session token.
	ClaimsSubject string
	// ClaimsIssuer is the effective issuer (initial issuer when available).
	ClaimsIssuer string
	// PrincipalTags are the AWS session principal tags from the session token.
	PrincipalTags map[string][]string
}

// SetRequestAccessKeyID stores the incoming request AKID in the request context.
func SetRequestAccessKeyID(r *http.Request, akid string) {
	if rCtx := get(r); rCtx != nil {
		if rCtx.RequestAccessKeyID != "" && rCtx.RequestAccessKeyID != akid {
			slog.WarnContext(r.Context(), "Overriding RequestAccessKeyID this should not happen",
				"old", rCtx.RequestAccessKeyID, "new", akid)
		}
		rCtx.RequestAccessKeyID = akid
		return
	}
	slog.Error( // #nosec G706 -- structured logging of diagnostic request metadata
		"Attempting to set RequestAccessKeyID without existing request context",
		"request", r,
		"akid", akid,
	)
}

// GetRequestAccessKeyID returns the incoming request AKID stored in the request context.
func GetRequestAccessKeyID(r *http.Request) (string, error) {
	if rCtx := get(r); rCtx != nil {
		return rCtx.RequestAccessKeyID, nil
	}
	return "", errors.New("no RequestAccessKeyID stored in requestctx")
}

// SetCredentialSelectionData stores the parsed token-derived selection data in the request context.
func SetCredentialSelectionData(r *http.Request, data *CredentialSelectionData) {
	if rCtx := get(r); rCtx != nil {
		if rCtx.CredentialSelectionData != nil {
			slog.WarnContext(r.Context(), "Overriding CredentialSelectionData this should not happen")
		}
		rCtx.CredentialSelectionData = data
		return
	}
	slog.Error( // #nosec G706 -- structured logging of diagnostic request metadata
		"Attempting to set CredentialSelectionData without existing request context",
		"request", r,
	)
}

// GetCredentialSelectionData returns the cached credential selection data from the request context.
func GetCredentialSelectionData(r *http.Request) (*CredentialSelectionData, error) {
	if rCtx := get(r); rCtx != nil {
		if rCtx.CredentialSelectionData == nil {
			return nil, errors.New("no CredentialSelectionData stored in requestctx")
		}
		return rCtx.CredentialSelectionData, nil
	}
	return nil, errors.New("no requestctx available")
}

func SetOperation(r *http.Request, operation fmt.Stringer) {
	if rCtx := get(r); rCtx != nil {
		rCtx.Operation = operation
		return
	}
	slog.Error( // #nosec G706 -- structured logging of diagnostic request metadata
		"Attempting to set operation without existing request context",
		"request", r,
		"operation", operation.String(),
	)
}

func GetOperation(r *http.Request) fmt.Stringer {
	if rCtx := get(r); rCtx != nil {
		return rCtx.Operation
	}
	return nil
}

func get(r *http.Request) *RequestCtx {
	rCtx, ok := FromContext(r.Context())
	if !ok {
		return nil
	}
	return rCtx
}

// Add information for access log for an HTTP request.
// This request expects that a requestCtx was already created and is part of
// the context of the HTTP request
func AddAccessLogInfo(r *http.Request, groupName string, attrs ...slog.Attr) {
	if rCtx := get(r); rCtx != nil {
		rCtx.AddAccessLogInfo(groupName, attrs...)
		return
	}
	slog.Error( // #nosec G706 -- structured logging of diagnostic request metadata
		"Attempting to add access log info without request context",
		"group_name", groupName,
		"attributes", attrs,
		"request", r,
	)
}

func (c *RequestCtx) GetAccessLogInfo() LogAttrs {
	additionalLogInfo := []slog.Attr{}
	for groupName, groupAttrs := range c.accessLogAttrs {
		additionalLogInfo = append(
			additionalLogInfo,
			slog.Attr{
				Key:   groupName,
				Value: slog.GroupValue(groupAttrs...)},
		)
	}
	return additionalLogInfo
}

func (c *RequestCtx) SetDataKey(key string, value any) {
	c.data[key] = value
}

var ErrNoSuchKey = errors.New("no such key")
var ErrInvalidType = errors.New("invalid type for key")

func (c *RequestCtx) GetStringData(key string) (string, error) {
	v, ok := c.data[key]
	if !ok {
		return "", ErrNoSuchKey
	}
	s, ok := v.(string)
	if !ok {
		return "", ErrInvalidType
	}
	return s, nil
}

type key int

var requestCtxKey key

func getRandomRequestId() string {
	return uuid.New().String()
}

const XRequestID string = "X-Request-ID"

// A heuristic to cheaply check whether a structure is UUID4-like
// version info is not checked as the goal is mostly to have consistent
// logging format and lengths
func hasUUID4Format(s string) bool {
	if len(s) != 36 {
		return false
	}
	if s[8] != '-' || s[13] != '-' || s[23] != '-' {
		return false
	}
	return true
}

// Get the RequestId for a request. If none is provided a Unique uuid4
// will be generated and provided lower case. If the request provided
// it via the X-Request-ID
func getRequestIdFromHttpRequest(req *http.Request) string {
	reqId := req.Header.Get(XRequestID)
	if reqId != "" && hasUUID4Format(reqId) {
		return strings.ToUpper(reqId) //We force this to be upper case
	}
	//Let's try query parameter
	reqId = req.URL.Query().Get(XRequestID)
	if reqId != "" && hasUUID4Format(reqId) {
		return strings.ToUpper(reqId) //We force this to be upper case
	}
	return getRandomRequestId() //This is a lower case string
}

func NewContextFromHttpRequest(req *http.Request) context.Context {
	return NewContextFromHttpRequestWithStartTime(req, time.Now())
}

type emptyError string

func (e emptyError) String() string {
	return "-"
}

var noError emptyError

func NewContextFromHttpRequestWithStartTime(req *http.Request, reqStartTime time.Time) context.Context {
	rCtx := RequestCtx{
		RequestID:      getRequestIdFromHttpRequest(req),
		Time:           reqStartTime,
		RemoteIP:       extractClientIP(req),
		RequestURI:     req.RequestURI,
		Referer:        req.Referer(),
		UserAgent:      req.UserAgent(),
		Host:           req.Host,
		accessLogAttrs: map[string]LogAttrs{},
		data:           map[string]any{},
		Error:          noError,
	}
	return NewContext(req.Context(), &rCtx)
}

// trustedProxyNets holds the networks from which X-Forwarded-For and
// X-Real-Ip headers are trusted for client-IP resolution.
// Set once at startup via SetTrustedProxies before serving requests.
var trustedProxyNets []*net.IPNet

// SetTrustedProxies configures the networks whose forwarding headers are
// trusted. Call once at startup, before serving requests. Accepts CIDR
// notation ("10.0.0.0/8") or bare IP addresses ("10.1.2.3").
func SetTrustedProxies(cidrs []string) error {
	nets, err := parseTrustedProxyCIDRs(cidrs)
	if err != nil {
		return err
	}
	trustedProxyNets = nets
	return nil
}

// parseTrustedProxyCIDRs converts a slice of CIDR strings or bare IP
// addresses into a slice of *net.IPNet values.
func parseTrustedProxyCIDRs(cidrs []string) ([]*net.IPNet, error) {
	result := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		// Try CIDR notation first.
		_, ipNet, err := net.ParseCIDR(raw)
		if err == nil {
			result = append(result, ipNet)
			continue
		}
		// Fall back to bare IP → /32 (IPv4) or /128 (IPv6).
		ip := net.ParseIP(raw)
		if ip == nil {
			return nil, fmt.Errorf("invalid trusted proxy CIDR or IP address %q", raw)
		}
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		_, ipNet, _ = net.ParseCIDR(fmt.Sprintf("%s/%d", ip.String(), bits))
		result = append(result, ipNet)
	}
	return result, nil
}

// isTrustedProxy reports whether the given IP string is contained in any of
// the configured trusted proxy networks.
func isTrustedProxy(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, network := range trustedProxyNets {
		if network.Contains(parsed) {
			return true
		}
	}
	return false
}

// peerIPFromRemoteAddr extracts the host portion of a "host:port" string.
// Returns the raw string when net.SplitHostPort fails (e.g. bare IP).
func peerIPFromRemoteAddr(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// extractClientIP resolves the apparent client IP from the incoming HTTP
// request.
//
// X-Forwarded-For and X-Real-Ip are only honoured when the direct TCP peer
// (RemoteAddr) is listed in the trusted proxy networks configured via
// SetTrustedProxies. When a forwarding header is present from an untrusted
// peer, a WARN is logged and the raw RemoteAddr is used instead. This
// prevents a client from spoofing its IP by injecting forwarding headers.
//
// When no trusted proxies are configured (the default), forwarding headers
// are never trusted and RemoteAddr is always used.
//
// X-Forwarded-For is walked right-to-left when the peer is trusted. Each
// entry was appended by a successive hop; starting from the right allows us
// to skip over hops that are themselves trusted proxies and arrive at the
// first IP that is not — i.e. the real client. This defeats a common
// spoofing technique where a client prepends a fake IP to the header before
// the request reaches the first trusted proxy.
//
// Example with trusted set {10.0.0.0/8}:
//
//	XFF: spoofed, 203.0.113.5, 10.0.0.2   RemoteAddr: 10.0.0.1 (trusted)
//	  → skip 10.0.0.2 (trusted)
//	  → return 203.0.113.5 (first untrusted from the right)
//	  → "spoofed" is never reached
//
// If every entry in the XFF header is a trusted proxy the leftmost entry is
// returned (fully-trusted chain, the leftmost is the originating client).
//
// Precedence when the peer is trusted:
//  1. X-Forwarded-For, evaluated right-to-left as described above.
//  2. X-Real-Ip (single value set by the trusted peer, no chain to walk).
//  3. The host portion of req.RemoteAddr.
func extractClientIP(req *http.Request) string {
	peerIP := peerIPFromRemoteAddr(req.RemoteAddr)

	hasForwardingHeader := req.Header.Get("X-Forwarded-For") != "" ||
		req.Header.Get("X-Real-Ip") != ""

	if hasForwardingHeader && !isTrustedProxy(peerIP) {
		slog.WarnContext(req.Context(),
			"Forwarding header ignored: peer is not a configured trusted proxy",
			"peerIP", peerIP,
			"hint", "set FAKES3PP_FORWARDED_HEADERS_TRUSTED_IPS to trust this peer",
		)
		return peerIP
	}

	if xff := req.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		// Walk right-to-left: skip trusted-proxy entries, return the first
		// untrusted one. That is the rightmost IP outside our trusted network,
		// i.e. the real client (or the last hop we cannot vouch for).
		for i := len(parts) - 1; i >= 0; i-- {
			ip := strings.TrimSpace(parts[i])
			if ip == "" {
				continue
			}
			if !isTrustedProxy(ip) {
				return ip
			}
		}
		// Every entry was a trusted proxy — the leftmost is the true origin.
		for _, part := range parts {
			if ip := strings.TrimSpace(part); ip != "" {
				return ip
			}
		}
	}
	if xr := strings.TrimSpace(req.Header.Get("X-Real-Ip")); xr != "" {
		return xr
	}
	return peerIP
}

// GetSourceIP returns the client IP address associated with the request.
// When a RequestCtx has been initialised (the production path goes through
// NewContextFromHttpRequestWithStartTime) the cached value is returned;
// otherwise the IP is extracted directly from the http.Request so that
// callers invoking handlers without the request-context middleware (for
// example in tests) still see a meaningful value.
func GetSourceIP(r *http.Request) string {
	if rCtx := get(r); rCtx != nil && rCtx.RemoteIP != "" {
		return rCtx.RemoteIP
	}
	if r == nil {
		return ""
	}
	return extractClientIP(r)
}

func NewContext(ctx context.Context, rCtx *RequestCtx) context.Context {
	return context.WithValue(ctx, requestCtxKey, rCtx)
}

func FromContext(ctx context.Context) (*RequestCtx, bool) {
	rCtx, ok := ctx.Value(requestCtxKey).(*RequestCtx)
	return rCtx, ok
}

func GetRequestID(ctx context.Context) string {
	rCtx, ok := FromContext(ctx)
	if ok {
		return rCtx.RequestID
	}
	return ""
}

// Special values for UpstreamHTTPStatus when no status was received from upstream.
const (
	// The request to upstream failed at transport level (DNS, connection, timeout, ...)
	UpstreamStatusTransportError = -1
	// No upstream request was made because a request filter matched
	UpstreamStatusFiltered = -2
)

func SetUpstreamHTTPStatus(r *http.Request, code int) {
	if rCtx := get(r); rCtx != nil {
		if rCtx.UpstreamHTTPStatus != 0 {
			if rCtx.UpstreamHTTPStatus == code {
				return
			}
			slog.WarnContext(r.Context(), "Overriding Upstream HTTP Status this should not happen", "Old code", rCtx.HTTPStatus, "New code", code)
		}
		rCtx.UpstreamHTTPStatus = code
		return
	}
	slog.Error( // #nosec G706 -- structured logging of diagnostic request metadata
		"Attempting to set Upstream HTTP Status code without existing request context",
		"request", r,
		"Upstream HTTP Status", code,
	)
}

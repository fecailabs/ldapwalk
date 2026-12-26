package bind

import (
	"fmt"

	"github.com/fecailabs/ldapwalk/internal/ber"
	"github.com/fecailabs/ldapwalk/internal/message"
)

const (
	Success                 = 0
	OperationsError         = 1
	ProtocolError           = 2
	TimeLimitExceeded       = 3
	SizeLimitExceeded       = 4
	AuthMethodNotSupported  = 7
	StrongerAuthRequired    = 8
	Referral                = 10
	AdminLimitExceeded      = 11
	ConfidentialityRequired = 13
	InvalidDNSyntax         = 34
	InappropriateAuth       = 48
	InvalidCredentials      = 49
	InsufficientAccess      = 50
	Busy                    = 51
	Unavailable             = 52
	UnwillingToPerform      = 53
	Other                   = 80
)

var resultNames = map[int]string{
	0:  "success",
	1:  "operationsError",
	2:  "protocolError",
	3:  "timeLimitExceeded",
	4:  "sizeLimitExceeded",
	5:  "compareFalse",
	6:  "compareTrue",
	7:  "authMethodNotSupported",
	8:  "strongerAuthRequired",
	10: "referral",
	11: "adminLimitExceeded",
	12: "unavailableCriticalExtension",
	13: "confidentialityRequired",
	14: "saslBindInProgress",
	16: "noSuchAttribute",
	17: "undefinedAttributeType",
	18: "inappropriateMatching",
	19: "constraintViolation",
	20: "typeOrValueExists",
	21: "invalidAttributeSyntax",
	32: "noSuchObject",
	33: "aliasProblem",
	34: "invalidDNSyntax",
	36: "aliasDereferencingProblem",
	48: "inappropriateAuthentication",
	49: "invalidCredentials",
	50: "insufficientAccessRights",
	51: "busy",
	52: "unavailable",
	53: "unwillingToPerform",
	54: "loopDetect",
	64: "namingViolation",
	65: "objectClassViolation",
	66: "notAllowedOnNonLeaf",
	67: "notAllowedOnRDN",
	68: "entryAlreadyExists",
	69: "objectClassModsProhibited",
	71: "affectsMultipleDSAs",
	80: "other",
}

func Name(code int) string {
	if name, ok := resultNames[code]; ok {
		return name
	}
	return fmt.Sprintf("unknown(%d)", code)
}

type Request struct {
	DN       string
	Password string
}

func (r Request) Encode() []byte {
	authTag := byte(ber.ClassContext | 0x00)
	return ber.Encode(message.OpBindRequest, cat(
		ber.EncodeInt(ber.TagInteger, 3),
		ber.Encode(ber.TagOctetString, []byte(r.DN)),
		ber.Encode(authTag, []byte(r.Password)),
	))
}

func Anonymous() Request {
	return Request{}
}

type Response struct {
	ResultCode int
	MatchedDN  string
	Diagnostic string
}

func (r Response) Failed() bool {
	return r.ResultCode != Success
}

func (r Response) Error() string {
	if r.MatchedDN != "" {
		return fmt.Sprintf("bind: %s (%s)", Name(r.ResultCode), r.MatchedDN)
	}
	return fmt.Sprintf("bind: %s", Name(r.ResultCode))
}

func Parse(data []byte) (Response, error) {
	msg, err := message.Decode(data)
	if err != nil {
		return Response{}, err
	}
	if msg.Tag != message.OpBindResponse {
		return Response{}, fmt.Errorf("ldap: expected bind response, got tag 0x%02x", msg.Tag)
	}
	return ParseOp(msg.Op)
}

func ParseOp(op []byte) (Response, error) {
	walker := ber.NewWalker(op)
	code, err := walker.Integer()
	if err != nil {
		return Response{}, fmt.Errorf("ldap: bind result code: %w", err)
	}
	matched, err := walker.OctetString()
	if err != nil {
		return Response{}, fmt.Errorf("ldap: bind matched dn: %w", err)
	}
	diagnostic, err := walker.OctetString()
	if err != nil {
		return Response{}, fmt.Errorf("ldap: bind diagnostic: %w", err)
	}
	return Response{ResultCode: int(code), MatchedDN: matched, Diagnostic: diagnostic}, nil
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

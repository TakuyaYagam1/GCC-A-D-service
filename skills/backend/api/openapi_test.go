package api_test

import (
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type openAPIDocument struct {
	OpenAPI    string              `yaml:"openapi"`
	Paths      map[string]pathItem `yaml:"paths"`
	Components struct {
		Schemas         map[string]schema         `yaml:"schemas"`
		SecuritySchemes map[string]securityScheme `yaml:"securitySchemes"`
	} `yaml:"components"`
	Limits serviceLimits `yaml:"x-skills-limits"`
}

type pathItem map[string]operation

func (p *pathItem) UnmarshalYAML(node *yaml.Node) error {
	parsed := make(pathItem)
	for index := 0; index+1 < len(node.Content); index += 2 {
		name := node.Content[index].Value
		switch name {
		case "delete", "get", "head", "options", "patch", "post", "put", "trace":
		default:
			continue
		}
		var operation operation
		if err := node.Content[index+1].Decode(&operation); err != nil {
			return err
		}
		parsed[name] = operation
	}
	*p = parsed
	return nil
}

type operation struct {
	OperationID  string                `yaml:"operationId"`
	Description  string                `yaml:"description"`
	RequestBody  *requestBody          `yaml:"requestBody"`
	Responses    map[string]response   `yaml:"responses"`
	Security     []map[string][]string `yaml:"security"`
	MaxBodyBytes int                   `yaml:"x-max-body-bytes"`
}

type requestBody struct {
	Content map[string]mediaType `yaml:"content"`
}

type mediaType struct {
	Schema schema `yaml:"schema"`
}

type response struct {
	Headers map[string]header `yaml:"headers"`
}

type header struct {
	Description string `yaml:"description"`
}

type schema struct {
	Ref        string            `yaml:"$ref"`
	Type       string            `yaml:"type"`
	Format     string            `yaml:"format"`
	Required   []string          `yaml:"required"`
	Properties map[string]schema `yaml:"properties"`
	MaxLength  int               `yaml:"maxLength"`
	MaxItems   int               `yaml:"maxItems"`
	Items      *schema           `yaml:"items"`
}

type securityScheme struct {
	Type   string `yaml:"type"`
	Scheme string `yaml:"scheme"`
	In     string `yaml:"in"`
	Name   string `yaml:"name"`
}

type serviceLimits struct {
	JSONBodyBytes           int `yaml:"json_body_bytes"`
	PortfolioArchiveBytes   int `yaml:"portfolio_archive_bytes"`
	PortfolioMultipartBytes int `yaml:"portfolio_multipart_bytes"`
	PortfolioExtractedBytes int `yaml:"portfolio_extracted_bytes"`
	PortfolioEntries        int `yaml:"portfolio_entries"`
	SampleJSONBytes         int `yaml:"sample_json_bytes"`
	DisclosureProofs        int `yaml:"disclosure_proofs"`
}

func loadContract(t *testing.T) openAPIDocument {
	t.Helper()

	contents, err := os.ReadFile("openapi.yml")
	if err != nil {
		t.Fatalf("read OpenAPI contract: %v", err)
	}

	var document openAPIDocument
	if err := yaml.Unmarshal(contents, &document); err != nil {
		t.Fatalf("decode OpenAPI contract: %v", err)
	}
	return document
}

func TestOpenAPIContractOperationIDs(t *testing.T) {
	document := loadContract(t)
	if document.OpenAPI != "3.2.0" {
		t.Fatalf("OpenAPI version = %q, want 3.2.0", document.OpenAPI)
	}

	want := []string{
		"getHealth",
		"registerUser", "loginUser", "refreshSession", "logoutUser", "getCurrentUser",
		"listOrganizations", "createOrganization", "getOrganization", "createInvitation",
		"acceptInvitation", "listMembers", "updateMemberRole",
		"createQualificationSchema", "getQualificationSchema",
		"issueCredential", "getCredential", "getPublicCredentialProof", "getHolderCredentialProof",
		"exchangeEvidenceGrant", "readCredentialEvidence",
		"createPortfolio", "getPortfolio", "readPortfolioPrivate", "importPortfolioPackage",
		"previewPortfolioPackage",
		"getOrganizationFederationKey", "createManagedFederationKey", "importFederationKey",
		"createPeerRequest", "approvePeerRequest", "importPeerRelation", "listFederationEdges",
		"promotePeerToRecovery",
		"createVaultRecord", "getVaultRecord", "createRecoveryCapsule", "recoverVaultRecord",
	}
	got := make([]string, 0, len(want))
	seen := make(map[string]struct{}, len(want))
	for _, pathItem := range document.Paths {
		for _, op := range pathItem {
			if op.OperationID == "" {
				continue
			}
			if _, exists := seen[op.OperationID]; exists {
				t.Errorf("duplicate operationId %q", op.OperationID)
			}
			seen[op.OperationID] = struct{}{}
			got = append(got, op.OperationID)
			if _, ok := op.Responses["default"]; !ok {
				t.Errorf("operation %q has no central default error response", op.OperationID)
			}
		}
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("operation IDs = %v, want %v", got, want)
	}
}

func TestOpenAPIInvitationRequiresOwner(t *testing.T) {
	document := loadContract(t)
	invitation, ok := findOperation(document, "createInvitation")
	if !ok {
		t.Fatal("createInvitation operation is missing")
	}
	description := strings.ToLower(invitation.Description)
	if !strings.Contains(description, "owner") || strings.Contains(description, "owner or issuer") {
		t.Fatalf("createInvitation description = %q, want owner-only authorization", invitation.Description)
	}
}

func TestOpenAPIContractErrorsAndSessionTransport(t *testing.T) {
	document := loadContract(t)
	errorSchema, ok := document.Components.Schemas["Error"]
	if !ok {
		t.Fatal("Error schema is missing")
	}
	for _, field := range []string{"code", "message", "request_id"} {
		if !containsContractField(errorSchema.Required, field) {
			t.Errorf("Error.required does not include %q", field)
		}
	}

	access := document.Components.SecuritySchemes["accessToken"]
	if access.Type != "http" || access.Scheme != "bearer" {
		t.Errorf("accessToken security scheme = %#v, want HTTP bearer", access)
	}
	refresh := document.Components.SecuritySchemes["refreshCookie"]
	if refresh.Type != "apiKey" || refresh.In != "cookie" || refresh.Name != "refresh_token" {
		t.Errorf("refreshCookie security scheme = %#v, want refresh_token cookie", refresh)
	}

	for _, operationID := range []string{"loginUser", "refreshSession", "logoutUser"} {
		op, ok := findOperation(document, operationID)
		if !ok {
			t.Fatalf("operation %q is missing", operationID)
		}
		found := false
		for _, response := range op.Responses {
			if cookie, ok := response.Headers["Set-Cookie"]; ok {
				found = true
				for _, attribute := range []string{"refresh_token", "Path=/api/v1/auth", "HttpOnly", "SameSite=Strict"} {
					if !strings.Contains(cookie.Description, attribute) {
						t.Errorf("%s Set-Cookie description %q does not document %q", operationID, cookie.Description, attribute)
					}
				}
			}
		}
		if !found {
			t.Errorf("operation %q does not document Set-Cookie", operationID)
		}
	}

	for _, operationID := range []string{"refreshSession", "logoutUser"} {
		op, _ := findOperation(document, operationID)
		if !hasSecurityScheme(op.Security, "refreshCookie") || hasSecurityScheme(op.Security, "accessToken") {
			t.Errorf("%s security = %#v, want only refreshCookie", operationID, op.Security)
		}
	}
	login, _ := findOperation(document, "loginUser")
	if len(login.Security) != 0 {
		t.Errorf("loginUser unexpectedly requires security: %#v", login.Security)
	}
	currentUser, _ := findOperation(document, "getCurrentUser")
	if !hasSecurityScheme(currentUser.Security, "accessToken") {
		t.Errorf("getCurrentUser security = %#v, want accessToken", currentUser.Security)
	}

	acceptInvitation, _ := findOperation(document, "acceptInvitation")
	if !hasSecurityScheme(acceptInvitation.Security, "accessToken") {
		t.Error("acceptInvitation must bind membership to an authenticated user")
	}

	session := document.Components.Schemas["SessionResponse"]
	if _, ok := session.Properties["access_token"]; !ok {
		t.Error("SessionResponse does not return the access token in JSON")
	}
}

func TestOpenAPIContractRequestAndDisclosureLimits(t *testing.T) {
	document := loadContract(t)
	if got, want := document.Limits, (serviceLimits{
		JSONBodyBytes:           131072,
		PortfolioArchiveBytes:   1048576,
		PortfolioMultipartBytes: 1114112,
		PortfolioExtractedBytes: 2097152,
		PortfolioEntries:        32,
		SampleJSONBytes:         65536,
		DisclosureProofs:        16,
	}); got != want {
		t.Fatalf("service limits = %#v, want %#v", got, want)
	}

	for _, pathItem := range document.Paths {
		for _, op := range pathItem {
			if op.RequestBody == nil {
				continue
			}
			for contentType := range op.RequestBody.Content {
				if strings.HasPrefix(contentType, "application/json") && (op.MaxBodyBytes <= 0 || op.MaxBodyBytes > document.Limits.JSONBodyBytes) {
					t.Errorf("JSON operation %q body limit = %d, want 1..%d bytes", op.OperationID, op.MaxBodyBytes, document.Limits.JSONBodyBytes)
				}
			}
		}
	}

	importPackage, ok := findOperation(document, "importPortfolioPackage")
	if !ok {
		t.Fatal("importPortfolioPackage is missing")
	}
	if importPackage.MaxBodyBytes != document.Limits.PortfolioMultipartBytes {
		t.Errorf("portfolio upload body limit = %d, want %d", importPackage.MaxBodyBytes, document.Limits.PortfolioMultipartBytes)
	}
	form, ok := importPackage.RequestBody.Content["multipart/form-data"]
	if !ok {
		t.Fatal("portfolio upload is not multipart/form-data")
	}
	upload, ok := resolveSchema(document, form.Schema)
	if !ok {
		t.Fatalf("portfolio upload schema reference %q is missing", form.Schema.Ref)
	}
	archive, ok := upload.Properties["archive"]
	if !ok || archive.MaxLength != document.Limits.PortfolioArchiveBytes {
		t.Errorf("portfolio archive schema = %#v, want maxLength %d", archive, document.Limits.PortfolioArchiveBytes)
	}
	proofs := document.Components.Schemas["DisclosureBundle"].Properties["proofs"]
	if proofs.MaxItems != document.Limits.DisclosureProofs {
		t.Errorf("disclosure proofs maxItems = %d, want %d", proofs.MaxItems, document.Limits.DisclosureProofs)
	}
}

func resolveSchema(document openAPIDocument, value schema) (schema, bool) {
	if value.Ref == "" {
		return value, true
	}
	const prefix = "#/components/schemas/"
	if !strings.HasPrefix(value.Ref, prefix) {
		return schema{}, false
	}
	resolved, ok := document.Components.Schemas[strings.TrimPrefix(value.Ref, prefix)]
	return resolved, ok
}

func findOperation(document openAPIDocument, operationID string) (operation, bool) {
	for _, pathItem := range document.Paths {
		for _, op := range pathItem {
			if op.OperationID == operationID {
				return op, true
			}
		}
	}
	return operation{}, false
}

func hasSecurityScheme(security []map[string][]string, name string) bool {
	for _, requirement := range security {
		if _, ok := requirement[name]; ok {
			return true
		}
	}
	return false
}

func containsContractField(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestOpenAPIContractKeepsCredentialPrivateClaimsOutOfPublicResponse(t *testing.T) {
	credential := loadContract(t).Components.Schemas["Credential"]
	for _, privateField := range []string{"holder_id", "subject_id", "evidence_policy", "evidence_note"} {
		if _, present := credential.Properties[privateField]; present {
			t.Errorf("public Credential response exposes private field %q", privateField)
		}
	}
}

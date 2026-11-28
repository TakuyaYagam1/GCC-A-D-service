package v1

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/api"
)

const (
	jsonBodyLimitBytes      int64 = 128 << 10
	portfolioArchiveLimit   int64 = 1 << 20
	portfolioPackagesPrefix       = "/api/v1/portfolios/"
	portfolioPackagesSuffix       = "/packages"
)

func NewRouter(handler *Handler) http.Handler {
	server, err := api.NewServer(
		handler,
		handler.security,
		api.WithErrorHandler(errorHandler),
		api.WithNotFound(func(writer http.ResponseWriter, request *http.Request) {
			errorHandler(request.Context(), writer, request, errNotFound)
		}),
		api.WithMethodNotAllowed(func(writer http.ResponseWriter, request *http.Request, allowed string) {
			if allowed != "" {
				writer.Header().Set("Allow", allowed)
			}
			errorHandler(request.Context(), writer, request, errMethodNotAllowed)
		}),
	)
	if err != nil {
		panic(fmt.Errorf("create OpenAPI router: %w", err))
	}

	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestID := request.Header.Get(requestIDHeader)
		if !validRequestID(requestID) {
			requestID = newRequestID()
		}
		writer.Header().Set(requestIDHeader, requestID)
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		request = request.WithContext(withRequestID(request.Context(), requestID))
		bodyLimit := requestBodyLimit(request)
		if request.ContentLength > bodyLimit {
			errorHandler(request.Context(), writer, request, &http.MaxBytesError{Limit: bodyLimit})
			return
		}
		request.Body = http.MaxBytesReader(writer, request.Body, bodyLimit)
		server.ServeHTTP(writer, request)
	})
}

func requestBodyLimit(request *http.Request) int64 {
	if request.Method != http.MethodPost || !strings.HasPrefix(request.URL.Path, portfolioPackagesPrefix) || !strings.HasSuffix(request.URL.Path, portfolioPackagesSuffix) {
		return jsonBodyLimitBytes
	}
	portfolioID := strings.TrimSuffix(strings.TrimPrefix(request.URL.Path, portfolioPackagesPrefix), portfolioPackagesSuffix)
	if portfolioID == "" || strings.Contains(portfolioID, "/") {
		return jsonBodyLimitBytes
	}
	return portfolioArchiveLimit
}

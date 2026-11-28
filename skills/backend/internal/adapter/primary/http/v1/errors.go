package v1

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/api"
	"github.com/ogen-go/ogen/ogenerrors"
)

var (
	errNotImplemented   = errors.New("operation not implemented")
	errUnauthorized    = errors.New("authentication required")
	errNotFound         = errors.New("route not found")
	errMethodNotAllowed = errors.New("method not allowed")
)

func (h *Handler) NewError(ctx context.Context, err error) *api.ErrorStatusCode {
	status, response := newError(ctx, err)
	return &api.ErrorStatusCode{StatusCode: status, Response: response}
}

func errorHandler(ctx context.Context, writer http.ResponseWriter, _ *http.Request, err error) {
	status, response := newError(ctx, err)
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	if requestID := requestIDFromContext(ctx); requestID != "" {
		writer.Header().Set(requestIDHeader, requestID)
	}
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(response)
}

func newError(ctx context.Context, err error) (int, api.Error) {
	status := http.StatusInternalServerError
	code := "internal_error"
	message := "internal server error"

	switch {
	case errors.Is(err, errNotImplemented):
		status = http.StatusNotImplemented
		code = "not_implemented"
		message = "operation is not implemented"
	case errors.Is(err, errUnauthorized), errors.Is(err, ogenerrors.ErrSecurityRequirementIsNotSatisfied):
		status = http.StatusUnauthorized
		code = "unauthorized"
		message = "authentication required"
	case errors.Is(err, errNotFound):
		status = http.StatusNotFound
		code = "not_found"
		message = "resource not found"
	case errors.Is(err, errMethodNotAllowed):
		status = http.StatusMethodNotAllowed
		code = "method_not_allowed"
		message = "method not allowed"
	default:
		var bodyTooLarge *http.MaxBytesError
		var requestDecodeError *ogenerrors.DecodeRequestError
		var paramsDecodeError *ogenerrors.DecodeParamsError
		switch {
		case errors.As(err, &bodyTooLarge):
			status = http.StatusRequestEntityTooLarge
			code = "request_too_large"
			message = "request body exceeds the allowed size"
		case errors.As(err, &requestDecodeError), errors.As(err, &paramsDecodeError):
			status = http.StatusBadRequest
			code = "bad_request"
			message = "invalid request"
		}
	}

	return status, api.Error{
		Code:      code,
		Message:   message,
		RequestID: requestIDFromContext(ctx),
	}
}

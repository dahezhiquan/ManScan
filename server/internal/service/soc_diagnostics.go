package service

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
)

// SOCFailureDetails 只保留固定分类及数字，不包含底层报错、员工信息或远端正文。
type SOCFailureDetails struct {
	Stage        string
	Reason       string
	HTTPStatus   int
	BusinessCode *int64
}

type socFailure struct {
	failure error
	details SOCFailureDetails
}

func (e *socFailure) Error() string { return e.failure.Error() }
func (e *socFailure) Unwrap() error { return e.failure }

func newSOCFailure(failure error, stage, reason string, status int) *socFailure {
	return &socFailure{failure: failure, details: SOCFailureDetails{Stage: stage, Reason: reason, HTTPStatus: status}}
}

// SOCFailureDiagnostic 返回可安全写入日志的诊断信息；未知错误不透出原文。
func SOCFailureDiagnostic(err error) SOCFailureDetails {
	var failure *socFailure
	if errors.As(err, &failure) {
		return failure.details
	}
	return SOCFailureDetails{Stage: "unknown", Reason: "unclassified"}
}

func socTransportReason(err error) string {
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
		return "timeout"
	}
	var certificate *tls.CertificateVerificationError
	if errors.As(err, &certificate) {
		return "tls_certificate"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "dns"
	}
	var connection *net.OpError
	if errors.As(err, &connection) {
		return "connection"
	}
	return "transport"
}

func socJSONReason(err error) string {
	var mismatch *json.UnmarshalTypeError
	if errors.As(err, &mismatch) {
		return "response_field_type"
	}
	return "invalid_json"
}

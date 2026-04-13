package httpclients

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

type TransportConfig struct {
	Timeout               time.Duration
	DialTimeout           time.Duration
	KeepAlive             time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	ExpectContinueTimeout time.Duration
	IdleConnTimeout       time.Duration
	MaxIdleConnsPerHost   int
	MaxIdleConns          int
	MaxConnsPerHost       int
	DisableKeepAlives     bool
	DisableCompression    bool
	ForceAttemptHTTP2     bool
	InsecureSkipVerify    bool
}

type SOCKS5Config struct {
	ProxyAddress string
	Username     string
	Password     string
	Transport    TransportConfig
}

// NewStandardClient создает стандартный HTTP-клиент без прокси.
//
// Назначение:
//   - предоставить единый способ собрать *http.Client для прямых подключений;
//   - применить безопасные значения по умолчанию, если часть полей не заполнена.
//
// Поведение:
//   - принимает TransportConfig от приложения;
//   - дополняет конфиг значениями по умолчанию через withDefaults();
//   - создает http.Transport и http.Client с CheckRedirect = http.ErrUseLastResponse.
//
// Возвращает готовый *http.Client.
func NewStandardClient(cfg TransportConfig) *http.Client {
	applied := cfg.withDefaults()
	transport := newBaseTransport(applied)
	return newHTTPClient(transport, applied.Timeout)
}

// NewSOCKS5Client создает HTTP-клиент, отправляющий трафик через SOCKS5-прокси.
//
// Назначение:
//   - создать клиент с SOCKS5 dialer без автоматических fallback-стратегий;
//   - оставить контроль над настройками и обработкой ошибок на стороне приложения.
//
// Входные параметры:
//   - SOCKS5Config.ProxyAddress — адрес прокси в формате "host:port" (обязателен);
//   - SOCKS5Config.Username/Password — учетные данные для прокси (опционально);
//   - SOCKS5Config.Transport — конфигурация transport и таймаутов клиента.
//
// Поведение:
//   - валидирует ProxyAddress;
//   - строит SOCKS5 dialer через golang.org/x/net/proxy;
//   - переопределяет DialContext у transport, чтобы любые исходящие соединения
//     шли через socksDialer.Dial(network, addr).
//
// Возвращает:
//   - *http.Client при успешном создании;
//   - error, если невозможно создать SOCKS5 dialer или не передан адрес прокси.
func NewSOCKS5Client(cfg SOCKS5Config) (*http.Client, error) {
	if strings.TrimSpace(cfg.ProxyAddress) == "" {
		return nil, fmt.Errorf("proxy address is required")
	}

	applied := cfg.Transport.withDefaults()
	auth := socksAuth(cfg.Username, cfg.Password)

	socksDialer, err := proxy.SOCKS5("tcp", cfg.ProxyAddress, auth, &net.Dialer{
		Timeout:   applied.DialTimeout,
		KeepAlive: applied.KeepAlive,
	})
	if err != nil {
		return nil, fmt.Errorf("create socks5 dialer: %w", err)
	}

	transport := newBaseTransport(applied)
	transport.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
		return socksDialer.Dial(network, addr)
	}

	return newHTTPClient(transport, applied.Timeout), nil
}

// socksAuth подготавливает структуру авторизации для SOCKS5.
//
// Если и username, и password пустые (после TrimSpace), возвращает nil —
// это означает подключение к прокси без аутентификации.
// В противном случае возвращает *proxy.Auth с переданными значениями.
func socksAuth(username, password string) *proxy.Auth {
	if strings.TrimSpace(username) == "" && strings.TrimSpace(password) == "" {
		return nil
	}

	return &proxy.Auth{
		User:     username,
		Password: password,
	}
}

// newBaseTransport создает базовый http.Transport из TransportConfig.
//
// Функция собирает:
//   - net.Dialer с таймаутом и keepalive;
//   - HTTP transport-параметры (пулы, таймауты, compression, HTTP2, TLS).
//
// Используется как общая точка построения transport для стандартного и SOCKS5
// клиентов. Для SOCKS5 DialContext переопределяется отдельно после вызова этой функции.
func newBaseTransport(cfg TransportConfig) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   cfg.DialTimeout,
		KeepAlive: cfg.KeepAlive,
	}

	return &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     cfg.ForceAttemptHTTP2,
		TLSHandshakeTimeout:   cfg.TLSHandshakeTimeout,
		ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
		ExpectContinueTimeout: cfg.ExpectContinueTimeout,
		MaxIdleConnsPerHost:   cfg.MaxIdleConnsPerHost,
		MaxIdleConns:          cfg.MaxIdleConns,
		MaxConnsPerHost:       cfg.MaxConnsPerHost,
		DisableKeepAlives:     cfg.DisableKeepAlives,
		DisableCompression:    cfg.DisableCompression,
		IdleConnTimeout:       cfg.IdleConnTimeout,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.InsecureSkipVerify,
		},
	}
}

// newHTTPClient создает http.Client с переданным transport и общим timeout.
//
// В клиенте намеренно отключено автоматическое следование redirect через
// CheckRedirect = http.ErrUseLastResponse, чтобы приложение само решало,
// как обрабатывать редиректы и промежуточные ответы.
func newHTTPClient(transport *http.Transport, timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// withDefaults применяет значения по умолчанию для TransportConfig.
//
// Логика:
//   - если числовые/временные поля не заданы (равны нулю), подставляются
//     стандартные значения библиотеки;
//   - если поле уже заполнено приложением, значение не изменяется.
//
// Возвращает новый TransportConfig со всеми необходимыми параметрами.
func (cfg TransportConfig) withDefaults() TransportConfig {
	out := cfg
	if out.Timeout == 0 {
		out.Timeout = 30 * time.Second
	}
	if out.DialTimeout == 0 {
		out.DialTimeout = 30 * time.Second
	}
	if out.KeepAlive == 0 {
		out.KeepAlive = 30 * time.Second
	}
	if out.TLSHandshakeTimeout == 0 {
		out.TLSHandshakeTimeout = 15 * time.Second
	}
	if out.ResponseHeaderTimeout == 0 {
		out.ResponseHeaderTimeout = 30 * time.Second
	}
	if out.ExpectContinueTimeout == 0 {
		out.ExpectContinueTimeout = 1 * time.Second
	}
	if out.IdleConnTimeout == 0 {
		out.IdleConnTimeout = 30 * time.Second
	}
	if out.MaxIdleConnsPerHost == 0 {
		out.MaxIdleConnsPerHost = 100
	}
	if out.MaxIdleConns == 0 {
		out.MaxIdleConns = 200
	}
	return out
}

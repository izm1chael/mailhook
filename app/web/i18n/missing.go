package i18n

import (
	"log/slog"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// MissingTotal counts catalog lookups that fell through to the key itself.
// The label is the locale that requested the message, not the English
// fallback, so translators can see which catalog still needs work.
var MissingTotal = prometheus.NewCounterVec(
	prometheus.CounterOpts{
		Name: "mailhook_i18n_missing_total",
		Help: "Total missing i18n message lookups by requested locale.",
	},
	[]string{"locale"},
)

func init() {
	prometheus.MustRegister(MissingTotal)
}

var missingLogged sync.Map

// missing records one failed lookup and logs it the first time it is seen.
func (t *Translator) missing(key string) {
	code := DefaultLocale
	if t != nil && t.locale.Code != "" {
		code = t.locale.Code
	}
	MissingTotal.WithLabelValues(code).Inc()
	if _, loaded := missingLogged.LoadOrStore(code+"\x00"+key, struct{}{}); !loaded {
		slog.Warn("i18n: missing message", "locale", code, "key", key)
	}
}

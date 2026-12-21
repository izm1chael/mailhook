{{/*
Common name and label helpers. Kept in the usual Helm shape so the chart can
be combined with other charts without label collisions.
*/}}

{{/* Chart name, optionally overridden. */}}
{{- define "mailhook.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Fully qualified release name. Uses the release name as-is when it already
contains the chart name, otherwise "<release>-<chart>".
*/}}
{{- define "mailhook.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/* Chart label: name-version, "+" replaced because labels must be valid. */}}
{{- define "mailhook.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* Selector labels: immutable, must not change between upgrades. */}}
{{- define "mailhook.selectorLabels" -}}
app.kubernetes.io/name: {{ include "mailhook.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/* Standard labels applied to every object. */}}
{{- define "mailhook.labels" -}}
helm.sh/chart: {{ include "mailhook.chart" . }}
{{ include "mailhook.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/* Service account name used by the MailHook pod. */}}
{{- define "mailhook.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "mailhook.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Fully qualified image reference. A digest wins over a tag; an empty tag
falls back to the chart's appVersion.
*/}}
{{- define "mailhook.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}
{{- end }}

{{/* Name of the PVC holding /data (SQLite database + EML store). */}}
{{- define "mailhook.dataClaimName" -}}
{{- default (include "mailhook.fullname" .) .Values.persistence.existingClaim }}
{{- end }}

{{/* Name of the PVC holding the feeds cache, when one is used. */}}
{{- define "mailhook.feedsClaimName" -}}
{{- default (printf "%s-feeds" (include "mailhook.fullname" .)) .Values.feedsCache.persistence.existingClaim }}
{{- end }}

{{/* Secret holding the PostgreSQL credentials (DSN or password). */}}
{{- define "mailhook.postgresSecretName" -}}
{{- default .Values.existingSecret .Values.database.postgres.existingSecret }}
{{- end }}

{{/* Secret holding S3 credentials (defaults to the chart's existingSecret). */}}
{{- define "mailhook.s3SecretName" -}}
{{- default .Values.existingSecret .Values.storage.s3.existingSecret }}
{{- end }}

{{/* Name of the backup destination PVC. */}}
{{- define "mailhook.backupClaimName" -}}
{{- default (printf "%s-backup" (include "mailhook.fullname" .)) .Values.backup.destination.existingClaim }}
{{- end }}

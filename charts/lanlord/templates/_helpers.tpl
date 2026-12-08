{{- define "lanlord.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "lanlord.fullname" -}}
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

{{- define "lanlord.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "lanlord.labels" -}}
helm.sh/chart: {{ include "lanlord.chart" . }}
{{ include "lanlord.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "lanlord.selectorLabels" -}}
app.kubernetes.io/name: {{ include "lanlord.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "lanlord.claimName" -}}
{{- default (include "lanlord.fullname" .) .Values.persistence.existingClaim }}
{{- end }}

{{/*
OIDC redirect URL: config.auth.oidc.redirectUrl, or built from the first
ingress host and config.basePath.
*/}}
{{- define "lanlord.oidcRedirectUrl" -}}
{{- $oidc := .Values.config.auth.oidc -}}
{{- if $oidc.redirectUrl -}}
{{- $oidc.redirectUrl -}}
{{- else if and .Values.ingress.enabled .Values.ingress.hosts -}}
{{- $host := (first .Values.ingress.hosts).host -}}
{{- $base := trimSuffix "/" (.Values.config.basePath | default "") -}}
{{- printf "%s://%s%s/auth/callback" (ternary "https" "http" (gt (len .Values.ingress.tls) 0)) $host $base -}}
{{- else -}}
{{- fail "config.auth.oidc.redirectUrl is required with auth mode oidc (or enable the ingress)" -}}
{{- end -}}
{{- end }}

{{/*
Public URL: config.publicUrl, the deprecated config.mqtt.publicUrl, or built
from the first ingress host and config.basePath; empty without any of them.
*/}}
{{- define "lanlord.publicUrl" -}}
{{- if .Values.config.publicUrl -}}
{{- .Values.config.publicUrl -}}
{{- else if .Values.config.mqtt.publicUrl -}}
{{- .Values.config.mqtt.publicUrl -}}
{{- else if and .Values.ingress.enabled .Values.ingress.hosts -}}
{{- $host := (first .Values.ingress.hosts).host -}}
{{- $base := trimSuffix "/" (.Values.config.basePath | default "") -}}
{{- printf "%s://%s%s" (ternary "https" "http" (gt (len .Values.ingress.tls) 0)) $host $base -}}
{{- end -}}
{{- end }}

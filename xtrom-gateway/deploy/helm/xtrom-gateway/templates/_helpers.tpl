{{- define "xtrom-gateway.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "xtrom-gateway.fullname" -}}
{{- printf "%s-%s" .Release.Name (include "xtrom-gateway.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "xtrom-gateway.labels" -}}
app.kubernetes.io/name: {{ include "xtrom-gateway.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: xtrom
{{- end -}}

{{- define "xtrom-gateway.selectorLabels" -}}
app.kubernetes.io/name: {{ include "xtrom-gateway.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "xtrom-gateway.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "xtrom-gateway.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
Image reference, digest-first. A digest pins the exact bytes that were signed and SLSA-attested; a tag
is only a name that a registry could re-point. Usage: include "xtrom-gateway.image" (list $ .Values.image "image")
*/}}
{{- define "xtrom-gateway.image" -}}
{{- $root := index . 0 -}}{{- $img := index . 1 -}}{{- $key := index . 2 -}}
{{- $digest := $img.digest | default "" -}}
{{- if $digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" $digest) -}}
{{- fail (printf "%s.digest must be sha256:<64 hex>, got %q" $key $digest) -}}
{{- end -}}
{{- printf "%s@%s" $img.repository $digest -}}
{{- else -}}
{{- if $root.Values.requireImageDigest -}}
{{- fail (printf "requireImageDigest=true: set %s.digest (see README: Verify and pin images)" $key) -}}
{{- end -}}
{{- printf "%s:%s" $img.repository ($img.tag | default $root.Chart.AppVersion) -}}
{{- end -}}
{{- end -}}

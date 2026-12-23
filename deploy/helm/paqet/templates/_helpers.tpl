{{- define "paqet.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "paqet.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "paqet.serverName" -}}
{{- printf "%s-server" (include "paqet.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "paqet.clientName" -}}
{{- printf "%s-client" (include "paqet.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "paqet.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "paqet.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "paqet.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/name: {{ include "paqet.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: paqetiyoos
environment: packetuse
{{- end -}}

{{- define "paqet.selectorLabels" -}}
app.kubernetes.io/name: {{ include "paqet.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "paqet.serverSelectorLabels" -}}
{{ include "paqet.selectorLabels" . }}
app.kubernetes.io/component: server
{{- end -}}

{{- define "paqet.clientSelectorLabels" -}}
{{ include "paqet.selectorLabels" . }}
app.kubernetes.io/component: client
{{- end -}}

{{- define "paqet.serverAddress" -}}
{{- if .Values.client.serverAddress -}}
{{- .Values.client.serverAddress -}}
{{- else -}}
{{- printf "%s.%s.svc.cluster.local:%v" (include "paqet.serverName" .) .Release.Namespace .Values.server.port -}}
{{- end -}}
{{- end -}}

{{- define "paqet.image" -}}
{{- $img := .Values.image -}}
{{- printf "%s:%s" $img.repository (default .Chart.AppVersion $img.tag) -}}
{{- end -}}

{{- define "paqet.secretName" -}}
{{- . | quote -}}
{{- end -}}

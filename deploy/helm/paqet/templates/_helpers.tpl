{{- define "paqet.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "paqet.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 48 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 48 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 48 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "paqet.serverName" -}}{{ include "paqet.fullname" . }}-server{{- end -}}
{{- define "paqet.clientName" -}}{{ include "paqet.fullname" . }}-client{{- end -}}
{{- define "paqet.testServerName" -}}{{ include "paqet.fullname" . }}-testserver{{- end -}}

{{- define "paqet.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "paqet.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "paqet.selectorLabels" -}}
app.kubernetes.io/name: {{ include "paqet.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "paqet.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "paqet.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: paqetiyoos
{{- end -}}

{{- define "paqet.serverAddress" -}}
{{- default (printf "%s.%s.svc:%v" (include "paqet.serverName" .) .Release.Namespace .Values.server.port) .Values.client.serverAddress -}}
{{- end -}}

{{- define "paqet.image" -}}
{{- $img := .Values.image -}}
{{- if $img.digest -}}
{{- printf "%s@%s" $img.repository $img.digest -}}
{{- else -}}
{{- printf "%s:%s" $img.repository (default .Chart.AppVersion $img.tag) -}}
{{- end -}}
{{- end -}}

{{/* The test Job's sidecar uses the client configuration. */}}
{{- define "paqet.needsClientConfig" -}}
{{- if or .Values.client.enabled (and .Values.testJob.enabled (eq .Values.testJob.mode "tunnel")) -}}true{{- end -}}
{{- end -}}

{{- define "paqet.unprivileged" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end -}}

{{/* dict "root" $ "role" .Values.server|.Values.client */}}
{{- define "paqet.transportSecurity" -}}
runAsUser: {{ .root.Values.transportRunAsUser }}
runAsNonRoot: {{ ne (int .root.Values.transportRunAsUser) 0 }}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
  add:
    - NET_RAW
    {{- if .role.podLocalIptables }}
    - NET_ADMIN
    {{- end }}
{{- end -}}

{{- define "paqet.transportEnv" -}}
- name: PAQET_INTERFACE
  value: {{ .role.interface | quote }}
- name: PAQET_RAW_PORT
  value: {{ .root.Values.server.port | quote }}
{{- if .role.podLocalIptables }}
- name: PAQET_POD_LOCAL_IPTABLES
  value: "1"
{{- end }}
{{- end -}}

{{- define "paqet.metricsRelayContainer" -}}
- name: metrics-relay
  image: {{ include "paqet.image" .root }}
  imagePullPolicy: {{ .root.Values.image.pullPolicy }}
  command: ["/usr/bin/socat"]
  args:
    - "TCP-LISTEN:{{ .role.metricsRelayPort }},fork,reuseaddr,max-children=8"
    - "TCP:127.0.0.1:{{ .role.metricsPort }}"
  ports:
    - name: metrics
      containerPort: {{ .role.metricsRelayPort }}
      protocol: TCP
  securityContext:
    {{- include "paqet.unprivileged" .root | nindent 4 }}
  resources:
    {{- toYaml .root.Values.metricsRelay.resources | nindent 4 }}
{{- end -}}

{{- define "paqet.clientEnv" -}}
{{- include "paqet.transportEnv" (dict "root" . "role" .Values.client) }}
{{- if not .Values.transportTLS.serverSPKISHA256 }}
- name: PAQET_SERVER_SPKI_FILE
  value: /etc/paqet/secrets/{{ .Values.transportTLS.clientPinKey }}
{{- end }}
{{- end -}}

{{/* The test Job creates its own account when the node API is on. */}}
{{- define "paqet.testProvisions" -}}
{{- if and .Values.testJob.enabled (eq .Values.testJob.mode "tunnel") .Values.server.enabled .Values.nodeApi.enabled -}}true{{- end -}}
{{- end -}}

{{- define "paqet.clientMounts" -}}
- name: config
  mountPath: /etc/paqet/config.yaml.tmpl
  subPath: config.yaml.tmpl
  readOnly: true
- name: secrets
  mountPath: /etc/paqet/secrets
  readOnly: true
- name: run
  mountPath: /run/paqet
- name: tmp
  mountPath: /tmp
{{- end -}}

{{- define "paqet.clientVolumes" -}}
- name: config
  configMap:
    name: {{ include "paqet.clientName" . }}-config
- name: secrets
  secret:
    secretName: {{ .Values.client.secretName }}
    defaultMode: 0440
- name: run
  emptyDir: {medium: Memory, sizeLimit: 1Mi}
- name: tmp
  emptyDir: {sizeLimit: 16Mi}
{{- end -}}

{{- define "paqet.scheduling" -}}
{{- with .nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

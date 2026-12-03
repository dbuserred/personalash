{{- define "cp.name" -}}{{ .Release.Name }}-control-plane{{- end -}}
{{- define "cp.image" -}}{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}{{- end -}}
{{- define "cp.secret" -}}{{ .Values.secrets.existingSecret | default (printf "%s-secrets" (include "cp.name" .)) }}{{- end -}}
{{- define "cp.serviceAccount" -}}{{ .Values.serviceAccount.name | default (include "cp.name" .) }}{{- end -}}
{{- define "cp.apiServiceAccount" -}}{{ if .Values.api.serviceAccount.roleArn }}{{ include "cp.name" . }}-api{{ else }}{{ include "cp.serviceAccount" . }}{{ end }}{{- end -}}
{{- define "cp.controllerServiceAccount" -}}{{ if .Values.controller.useApiIdentity }}{{ include "cp.apiServiceAccount" . }}{{ else }}{{ include "cp.serviceAccount" . }}{{ end }}{{- end -}}
{{- define "cp.labels" -}}
app.kubernetes.io/name: control-plane
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
{{- define "cp.selector" -}}
app.kubernetes.io/name: control-plane
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* Environment shared by every component. */}}
{{- define "cp.env" -}}
- name: CP_REGION
  value: {{ .Values.region | quote }}
- name: CP_REGIONS
  value: {{ join "," .Values.regions | quote }}
- name: CP_CELLS
  value: {{ join "," .Values.cells | quote }}
- name: CP_AUTO_MIGRATE
  value: "0"
{{- range $k, $v := .Values.config }}
- name: {{ $k }}
  value: {{ $v | quote }}
{{- end }}
{{- end -}}

{{/* Spread across zones and hosts; `component` is api or controller. */}}
{{- define "cp.spread" -}}
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: {{ .root.Values.topologySpread.zoneKey }}
    whenUnsatisfiable: {{ .root.Values.topologySpread.whenUnsatisfiable }}
    # A cordoned (lost) zone doesn't count, so its pods reschedule into the zones that are left.
    nodeTaintsPolicy: Honor
    labelSelector:
      matchLabels:
        {{- include "cp.selector" .root | nindent 8 }}
        app.kubernetes.io/component: {{ .component }}
  - maxSkew: 1
    topologyKey: {{ .root.Values.topologySpread.hostKey }}
    whenUnsatisfiable: ScheduleAnyway
    labelSelector:
      matchLabels:
        {{- include "cp.selector" .root | nindent 8 }}
        app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "cp.volumes" -}}
- name: tmp
  emptyDir: {}
- name: data
{{- if .Values.persistence.enabled }}
  persistentVolumeClaim:
    claimName: {{ include "cp.name" . }}-data
{{- else }}
  emptyDir: {}
{{- end }}
{{- if .Values.tls.secretName }}
- name: tls
  secret:
    secretName: {{ .Values.tls.secretName }}
{{- end }}
{{- end -}}

{{- define "cp.mounts" -}}
- name: tmp
  mountPath: /tmp
- name: data
  mountPath: /data
{{- if .Values.tls.secretName }}
- name: tls
  mountPath: /etc/cp-tls
  readOnly: true
{{- end }}
{{- end -}}

{{/* Egress of the API and controller pods (networkpolicy.yaml). */}}
{{- define "cp.egress" -}}
# Anywhere, except the node's instance metadata service: the pods use their own service account's
# role (IRSA), never the node's (TM-INFRA-5). Pods in every namespace are listed separately because
# an ipBlock isn't meant to match pod addresses. This covers the shared limits' Valkey on 6379
# (CP_VALKEY_URL): ElastiCache in the VPC, or a Valkey pod in the cluster (rehearsal, kind).
- to:
    - namespaceSelector: {}
- to:
    - ipBlock:
        cidr: "0.0.0.0/0"
        except: ["169.254.169.254/32"]
{{- if .Values.networkPolicy.ipv6 }}
    - ipBlock:
        cidr: "::/0"
        except: ["fd00:ec2::254/128"]
{{- end }}
{{- end -}}

{{/* ---- sandbox workers (sandbox.yaml; control_plane/sandbox.py) ---------------------------------- */}}
{{/* Their own name label: the policies that admit "the control plane's pods" (Valkey, the mail relay)
     don't admit them. The engine's policy admits them by this label (deploy/aws/k8s/engine-netpol.yaml). */}}
{{- define "cp.sandboxSelector" -}}
app.kubernetes.io/name: control-plane-sandbox
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: sandbox
{{- end -}}
{{- define "cp.sandboxLabels" -}}
{{ include "cp.sandboxSelector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
{{/* The dbt workers: the same name label (the engine's policy admits them by it and their component),
     their own component, so their Service, policy and budget select them alone. */}}
{{- define "cp.sandboxDbtSelector" -}}
app.kubernetes.io/name: control-plane-sandbox
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: sandbox-dbt
{{- end -}}
{{- define "cp.sandboxDbtLabels" -}}
{{ include "cp.sandboxDbtSelector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
{{- define "cp.sandboxSecret" -}}{{ .Values.sandbox.existingSecret | default (printf "%s-sandbox" (include "cp.name" .)) }}{{- end -}}

{{/* The API's and the controller's way to the workers: with it, analytics runners and dbt runs go
     there (never back to a local process while it is set). */}}
{{- define "cp.sandboxClientEnv" -}}
{{- if .Values.sandbox.enabled }}
- name: CP_SANDBOX_URL
  value: {{ printf "http://%s-sandbox.%s.svc:%v" (include "cp.name" .) .Release.Namespace .Values.sandbox.port | quote }}
- name: CP_SANDBOX_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "cp.sandboxSecret" . }}
      key: token
{{- end }}
{{- end -}}

{{/* The controller's way to the dbt workers (dbt runs go there, with their own token). */}}
{{- define "cp.sandboxDbtClientEnv" -}}
{{- if .Values.sandbox.enabled }}
- name: CP_SANDBOX_DBT_URL
  value: {{ printf "http://%s-sandbox-dbt.%s.svc:%v" (include "cp.name" .) .Release.Namespace .Values.sandbox.port | quote }}
- name: CP_SANDBOX_DBT_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "cp.sandboxSecret" . }}
      key: dbt-token
{{- end }}
{{- end -}}

{{- define "es.labels" -}}
app.kubernetes.io/part-of: edge-sentinel
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
{{- define "es.pod" -}}
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  seccompProfile: { type: RuntimeDefault }
{{- with .Values.nodeSelector }}
nodeSelector:
{{ toYaml . | indent 2 }}
{{- end }}
{{- end }}
{{- define "es.ctr" -}}
image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
imagePullPolicy: {{ .Values.image.pullPolicy }}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: { drop: [ALL] }
envFrom:
  - secretRef: { name: {{ .Values.secrets.existingSecret }} }
env:
  - { name: SENTINEL_MQTT_HOST, value: edge-sentinel-mqtt }
  - { name: SENTINEL_CONFIG, value: /etc/edge-sentinel/plant.yaml }
  - { name: SENTINEL_HOME, value: /opt/edge-sentinel }
  - { name: CELL_KEY_FILE, value: /etc/sentinel/cell.key }
  - { name: MODELS_DIR, value: /opt/edge-sentinel/models }
volumeMounts:
  - { name: config, mountPath: /etc/edge-sentinel }
  - { name: tmp, mountPath: /tmp }
{{- end }}

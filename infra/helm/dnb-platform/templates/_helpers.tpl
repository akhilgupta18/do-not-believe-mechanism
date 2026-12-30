{{- /* The console's name. Routes for another name than publicUrl's would leave the console out of reach. */}}
{{- define "dnb.host" -}}
{{- $url := regexReplaceAll ":[0-9]+$" (urlParse .Values.publicUrl).host "" -}}
{{- if and .Values.gateway.host (ne .Values.gateway.host $url) -}}
{{- fail (printf "gateway.host (%s) and publicUrl (%s) name different hosts" .Values.gateway.host .Values.publicUrl) -}}
{{- end -}}
{{- $url -}}
{{- end -}}

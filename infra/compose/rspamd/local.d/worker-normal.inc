# Rspamd normal worker configured exclusively as an internal HTTP scanner (/checkv2)
bind_socket = "0.0.0.0:11333";
task_timeout = 8s;
allow_raw_input = true;
# Never expose proxy/milter SMTP listener in MVP post-delivery architecture

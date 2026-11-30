echo 65536 > /sys/kernel/tracing/buffer_size_kb 
echo mmiotrace > /sys/kernel/tracing/current_tracer 
cat /sys/kernel/tracing/trace_pipe > trace.log
echo nop > /sys/kernel/tracing/current_tracer 


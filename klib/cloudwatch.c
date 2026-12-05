#include <kernel.h>
#include <aws.h>
#include <drivers/console.h>
#include <http.h>
#include <lwip.h>
#include <mktime.h>
#include <pagecache.h>
#include <tls.h>

#define CLOUDWATCH_SERVICE_NAME "monitoring"

#define CLOUDWATCH_LOG_SERVICE_NAME "logs"

#define CW_LOG_NEXT_SEQ_TOK "\"nextSequenceToken\""
#define CW_LOG_EXP_SEQ_TOK  "\"expectedSequenceToken\""

/* The console log store: a ring of descriptors, one per console line, and a
   ring of the line text they point into. Both are powers of two, so the
   monotonic indices mask into a position. */
#define CW_LOG_MAX_ENTRIES  2048
#define CW_LOG_REC_MASK     (CW_LOG_MAX_ENTRIES - 1)
#define CW_LOG_BUF_SIZE     (128 * KB)
#define CW_LOG_BUF_MASK     (CW_LOG_BUF_SIZE - 1)

declare_closure_struct(1, 1, void, cw_aws_cred_handler,
                       status_handler, complete,
                       aws_cred cred);
declare_closure_struct(1, 1, void, cw_aws_setup_complete,
                       timestamp, retry_backoff,
                       status s);

static struct cw {
    heap h;
    char region[16], hostname[64], servername[64];
    bytes region_len, hostname_len, servername_len;
    /* The three credentials are one unit: a refresh replaces all of them
       under cred_lock, and a request copies all of them out under it. The
       lock is a leaf, held across nothing but those copies. */
    struct spinlock cred_lock;
    char access_key[32], secret[64], token[2 * KB];
    bytes access_key_len, secret_len, token_len;
    closure_struct(cw_aws_cred_handler, aws_cred_handler);
    closure_struct(cw_aws_setup_complete, aws_setup_complete);
    timestamp metrics_interval;
    struct timer metrics_timer;
    closure_struct(timer_handler, metrics_timer_handler);
    struct console_driver log_driver;
    char log_servername[64];
    bytes log_servername_len;
    buffer log_group, log_stream, log_seq_token;
    boolean log_enabled;
    /* Console log store, written by cw_log_write() and read by the send path.
       log_lock is a leaf: it is never held across an allocation, a send, or
       anything that can log. */
    struct spinlock log_lock;
    char *log_buf;
    struct cw_log_rec *log_recs;
    u64 log_desc_head, log_desc_tail;   /* monotonic descriptor indices */
    u64 log_byte_head, log_byte_tail;   /* monotonic byte indices */
    u64 log_pending;                    /* records handed to a PutLogEvents in flight */
    closure_struct(connection_handler, log_conn_handler);
    buffer_handler log_out;
    closure_struct(input_buffer_handler, log_in_handler);
    closure_struct(value_handler, log_vh);
    buffer_handler log_resp_parser;
    struct timer log_timer;
    closure_struct(timer_handler, log_timer_handler);
    boolean log_inited, log_resp_recved;
    struct spinlock lock;
} cw;

/* One console line: its text sits in the byte ring at [off, off + len),
   masked, so it may wrap. */
typedef struct cw_log_rec {
    timestamp t;
    u32 off;
    u32 len;
} *cw_log_rec;

static boolean cw_aws_setup(void);

closure_function(4, 1, status, cw_aws_metadata_handler,
                 sstring, name, char *, dest, bytes *, dest_len, status_handler, complete,
                 buffer data)
{
    sstring name = bound(name);
    char *dest = bound(dest);
    bytes *dest_len = bound(dest_len);
    status_handler complete = bound(complete);
    if (data) {
        bytes len = buffer_length(data);
        if (len <= *dest_len) {
            buffer_read(data, dest, len);
            *dest_len = len;
            apply(complete, STATUS_OK);
        } else {
            apply(complete,
                  timm("result", "invalid AWS %s length %ld (max %ld)", name, len, dest_len));
        }
    } else {
        apply(complete, timm("result", "failed to get AWS %s", name));
    }
    closure_finish();
    return STATUS_OK;
}

define_closure_function(1, 1, void, cw_aws_cred_handler,
                        status_handler, complete,
                        aws_cred cred)
{
    status s;
    if (!cred) {
        s = timm("result", "failed to get AWS credentials");
        goto done;
    }
    bytes access_key_len = buffer_length(cred->access_key);
    bytes secret_len = buffer_length(cred->secret);
    bytes token_len = buffer_length(cred->token);
    if (access_key_len > sizeof(cw.access_key)) {
        s = timm("result", "invalid AWS access key length %ld", access_key_len);
        goto done;
    }
    if (secret_len > sizeof(cw.secret)) {
        s = timm("result", "invalid AWS secret length %ld", secret_len);
        goto done;
    }
    if (token_len > sizeof(cw.token)) {
        s = timm("result", "invalid AWS token length %ld", token_len);
        goto done;
    }
    spin_lock(&cw.cred_lock);
    buffer_read(cred->access_key, cw.access_key, access_key_len);
    cw.access_key_len = access_key_len;
    buffer_read(cred->secret, cw.secret, secret_len);
    cw.secret_len = secret_len;
    buffer_read(cred->token, cw.token, token_len);
    cw.token_len = token_len;
    spin_unlock(&cw.cred_lock);
    s = STATUS_OK;
  done:
    apply(bound(complete), s);
}

static boolean cw_aws_req_send(sstring service, sstring target, tuple req, buffer body,
                               buffer_handler out)
{
    /* Sign and send with a private copy of the credentials. A refresh can
       complete on another processor while this runs, and a signature made
       with the new access key and the old secret is refused as invalid. */
    char access_key[sizeof(cw.access_key)], secret[sizeof(cw.secret)];
    buffer token = allocate_buffer(cw.h, sizeof(cw.token));
    if (token == INVALID_ADDRESS)
        return false;
    spin_lock(&cw.cred_lock);
    bytes access_key_len = cw.access_key_len, secret_len = cw.secret_len;
    runtime_memcpy(access_key, cw.access_key, access_key_len);
    runtime_memcpy(secret, cw.secret, secret_len);
    runtime_memcpy(buffer_ref(token, 0), cw.token, cw.token_len);
    buffer_produce(token, cw.token_len);
    spin_unlock(&cw.cred_lock);
    boolean success = false;
    set(req, sym(x-amz-target), alloca_wrap_sstring(target));
    buffer auth = aws_req_sign(cw.h, isstring(cw.region, cw.region_len), service, ss("POST"),
                               req, body, isstring(access_key, access_key_len),
                               isstring(secret, secret_len));
    if (!auth)
        goto done;
    set(req, sym(Authorization), auth);
    set(req, sym(x-amz-security-token), token);
    status s = http_request(cw.h, out, HTTP_REQUEST_METHOD_POST, req, body);
    success = is_ok(s);
    if (!success)
        timm_dealloc(s);
    deallocate_buffer(auth);
  done:
    deallocate_buffer(token);
    return success;
}

closure_function(2, 0, void, cw_send_async,
                 void *, sender, ip_addr_t, addr)
{
    void (*sender)(const ip_addr_t *server) = bound(sender);
    sender(ip_addr_isany(&bound(addr)) ? 0 : &bound(addr));
    closure_finish();
}

static void cw_dns_cb(sstring name, const ip_addr_t *ipaddr, void *callback_arg)
{
    void (*sender)(const ip_addr_t *server) = callback_arg;
    thunk t = closure(cw.h, cw_send_async, sender, ipaddr ? *ipaddr : ip_addr_any);
    if (t != INVALID_ADDRESS)
        async_apply(t);
    else
        msg_err("%s: failed to allocate closure", func_ss);
}

static void cw_connect(sstring server, void (*handler)(const ip_addr_t *server))
{
    ip_addr_t cw_host;
    err_t err = dns_gethostbyname(server, &cw_host, cw_dns_cb, handler);
    switch (err) {
    case ERR_OK:
        cw_dns_cb(server, &cw_host, handler);
        break;
    case ERR_INPROGRESS:
        break;
    default:
        cw_dns_cb(server, 0, handler);
    }
}

/* Number of console lines buffered but not yet handed to a send. */
static u64 cw_log_buffered(void)
{
    u64 flags = spin_lock_irq(&cw.log_lock);
    u64 n = cw.log_desc_tail - cw.log_desc_head;
    spin_unlock_irq(&cw.log_lock, flags);
    return n;
}

closure_function(1, 1, void, cw_logstream_vh,
                 boolean, parsed,
                 value v)
{
    bound(parsed) = true;
    value resp = get(v, sym(start_line));
    if (resp) {
        buffer word;
        for (u64 i = 0; (word = get(resp, integer_key(i))); i++)
            if (buffer_strstr(word, ss("OK")) == 0)
                goto success;
    }
    buffer content = get_string(v, sym(content));
    if (content && (buffer_strstr(content, ss("ResourceAlreadyExistsException")) >= 0))
        goto success;
    msg_err("%s: unexpected response %v", func_ss, v);
    return;
  success:
    spin_lock(&cw.lock);
    cw.log_inited = true;
    spin_unlock(&cw.lock);
    /* the periodic flush timer (armed in cw_log_setup) ships what has buffered */
}

closure_function(3, 1, boolean, cw_log_meta_ibh,
                 buffer_handler, parser, boolean *, parsed, buffer_handler, out,
                 buffer data)
{
    status s = apply(bound(parser), data);
    if (!is_ok(s)) {
        msg_err("%s: failed to parse response: %v", func_ss, s);
        timm_dealloc(s);
        if (data) {
            apply(bound(out), 0);
            return true;
        }
    }
    if (!data) {
        closure_finish();
    } else if (*bound(parsed)) {
        apply(bound(out), 0);
        return true;
    }
    return false;
}

closure_function(2, 1, input_buffer_handler, cw_logstream_ch,
                 buffer_handler, parser, boolean *, parsed,
                 buffer_handler out)
{
    buffer_handler parser = bound(parser);
    boolean success = false;
    if (!out) {
        msg_err("%s: connection failed", func_ss);
        goto exit;
    }
    tuple req = allocate_tuple();
    if (req == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate request", func_ss);
        goto exit;
    }
    set(req, sym(url), alloca_wrap_cstring("/"));
    set(req, sym(host), alloca_wrap_buffer(cw.log_servername, cw.log_servername_len));
    aws_req_set_date(req, little_stack_buffer(16));
    set(req, sym(accept), alloca_wrap_cstring("application/json"));
    set(req, sym(content-type), alloca_wrap_cstring("application/x-amz-json-1.1"));
    buffer body = allocate_buffer(cw.h, 64);
    if (body == INVALID_ADDRESS)
        goto req_dealloc;
    bprintf(body, "{\"logGroupName\":\"%b\",\"logStreamName\":\"%b\"}",
            cw.log_group, cw.log_stream);
    input_buffer_handler ibh = closure(cw.h, cw_log_meta_ibh, parser, bound(parsed), out);
    if (ibh == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate input buffer handler", func_ss);
        goto req_done;
    }
    success = cw_aws_req_send(ss(CLOUDWATCH_LOG_SERVICE_NAME), ss("Logs_20140328.CreateLogStream"),
                              req, body, out);
    if (!success)
        deallocate_closure(ibh);
  req_done:
    if (!success)
        deallocate_buffer(body);
  req_dealloc:
    deallocate_value(req);
  exit:
    closure_finish();
    if (success) {
        return ibh;
    } else {
        apply(parser, 0);
        return INVALID_ADDRESS;
    }
}

static void cw_logstream_create(const ip_addr_t *server)
{
    if (!server) {
        msg_err("%s: failed to get server address", func_ss);
        return;
    }
    value_handler vh = closure(cw.h, cw_logstream_vh, false);
    if (vh == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate value handler", func_ss);
        return;
    }
    buffer_handler parser = allocate_http_parser(cw.h, false, vh);
    if (parser == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate HTTP parser", func_ss);
        deallocate_closure(vh);
        return;
    }
    connection_handler ch = closure(cw.h, cw_logstream_ch, parser,
                                    &closure_member(cw_logstream_vh, vh, parsed));
    if (ch == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate connection handler", func_ss);
        goto dealloc_parser;
    }
    if (tls_connect((ip_addr_t *)server, 443, ch) == 0)
        return;
    msg_err("%s: failed to connect to server", func_ss);
    deallocate_closure(ch);
  dealloc_parser:
    apply(parser, 0);
}

closure_function(1, 1, void, cw_loggroup_vh,
                 boolean, parsed,
                 value v)
{
    bound(parsed) = true;
    value resp = get(v, sym(start_line));
    if (resp) {
        buffer word;
        for (u64 i = 0; (word = get(resp, integer_key(i))); i++)
            if (buffer_strstr(word, ss("OK")) == 0)
                goto success;
    }
    buffer content = get_string(v, sym(content));
    if (content && (buffer_strstr(content, ss("ResourceAlreadyExistsException")) >= 0))
        goto success;
    msg_err("%s: unexpected response %v", func_ss, v);
    return;
  success:
    cw_connect(isstring(cw.log_servername, cw.log_servername_len), cw_logstream_create);
}

closure_function(2, 1, input_buffer_handler, cw_loggroup_ch,
                 buffer_handler, parser, boolean *, parsed,
                 buffer_handler out)
{
    buffer_handler parser = bound(parser);
    boolean success = false;
    if (!out) {
        msg_err("%s: connection failed", func_ss);
        goto exit;
    }
    tuple req = allocate_tuple();
    if (req == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate request", func_ss);
        goto exit;
    }
    set(req, sym(url), alloca_wrap_cstring("/"));
    set(req, sym(host), alloca_wrap_buffer(cw.log_servername, cw.log_servername_len));
    aws_req_set_date(req, little_stack_buffer(16));
    set(req, sym(accept), alloca_wrap_cstring("application/json"));
    set(req, sym(content-type), alloca_wrap_cstring("application/x-amz-json-1.1"));
    buffer body = allocate_buffer(cw.h, 32);
    if (body == INVALID_ADDRESS)
        goto req_dealloc;
    bprintf(body, "{\"logGroupName\":\"%b\"}", cw.log_group);
    input_buffer_handler ibh = closure(cw.h, cw_log_meta_ibh, parser, bound(parsed), out);
    if (ibh == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate input buffer handler", func_ss);
        goto req_done;
    }
    success = cw_aws_req_send(ss(CLOUDWATCH_LOG_SERVICE_NAME), ss("Logs_20140328.CreateLogGroup"),
                              req, body, out);
    if (!success)
        deallocate_closure(ibh);
  req_done:
    if (!success)
        deallocate_buffer(body);
  req_dealloc:
    deallocate_value(req);
  exit:
    closure_finish();
    if (success) {
        return ibh;
    } else {
        apply(parser, 0);
        return INVALID_ADDRESS;
    }
}

static void cw_loggroup_create(const ip_addr_t *server)
{
    if (!server) {
        msg_err("%s: failed to get server address", func_ss);
        return;
    }
    value_handler vh = closure(cw.h, cw_loggroup_vh, false);
    if (vh == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate value handler", func_ss);
        return;
    }
    buffer_handler parser = allocate_http_parser(cw.h, false, vh);
    if (parser == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate HTTP parser", func_ss);
        deallocate_closure(vh);
        return;
    }
    connection_handler ch = closure(cw.h, cw_loggroup_ch, parser,
                                    &closure_member(cw_loggroup_vh, vh, parsed));
    if (ch == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate connection handler", func_ss);
        goto dealloc_parser;
    }
    if (tls_connect((ip_addr_t *)server, 443, ch) == 0)
        return;
    msg_err("%s: failed to connect to server", func_ss);
    deallocate_closure(ch);
  dealloc_parser:
    apply(parser, 0);
}

static void cw_log_setup(void)
{
    spin_lock(&cw.lock);
    if (!cw.log_stream) {
        cw.log_stream = wrap_string(cw.hostname, cw.hostname_len);
        assert(cw.log_stream != INVALID_ADDRESS);
    }
    /* The flush timer is the only thing that starts a send, so it runs for as
       long as logging does, like the metrics timer above. */
    if (!timer_is_active(&cw.log_timer))
        register_timer(kernel_timers, &cw.log_timer, CLOCK_ID_MONOTONIC, seconds(10), false,
                       seconds(10), (timer_handler)&cw.log_timer_handler);
    if (!cw.log_inited) {
        cw.log_servername_len = MIN(rsnprintf(cw.log_servername, sizeof(cw.log_servername),
                                              CLOUDWATCH_LOG_SERVICE_NAME ".%s.amazonaws.com",
                                              isstring(cw.region, cw.region_len)),
                                    sizeof(cw.log_servername));
        cw_connect(isstring(cw.log_servername, cw.log_servername_len), cw_loggroup_create);
    }
    spin_unlock(&cw.lock);
}

closure_function(1, 2, void, cw_aws_setup_retry,
                 struct timer, t,
                 u64 expiry, u64 overruns)
{
    if (cw_aws_setup())
        closure_finish();
    else
        register_timer(kernel_timers, &bound(t), CLOCK_ID_MONOTONIC, seconds(5), false, 0,
                       (timer_handler)closure_self());
}

define_closure_function(1, 1, void, cw_aws_setup_complete,
                        timestamp, retry_backoff,
                        status s)
{
    if (is_ok(s)) {
        cw.servername_len = MIN(rsnprintf(cw.servername, sizeof(cw.servername),
                                          CLOUDWATCH_SERVICE_NAME ".%s.amazonaws.com",
                                          isstring(cw.region, cw.region_len)),
                                sizeof(cw.servername));
        bound(retry_backoff) = seconds(1);
        /* This completion also runs after a credential refresh, and the log
           path starts one without stopping the metrics timer first. */
        if (cw.metrics_interval && !timer_is_active(&cw.metrics_timer))
            register_timer(kernel_timers, &cw.metrics_timer, CLOCK_ID_MONOTONIC, 0, false,
                           cw.metrics_interval, (timer_handler)&cw.metrics_timer_handler);
        if (cw.log_enabled)
            cw_log_setup();
    } else {
        msg_err("CloudWatch setup failed: %v", s);
        timm_dealloc(s);
        timestamp retry_backoff = bound(retry_backoff);
        if (retry_backoff < seconds(3600))
            bound(retry_backoff) <<= 1;
        struct timer t = {0};
        init_timer(&t);
        timer_handler setup_retry = closure(cw.h, cw_aws_setup_retry, t);
        if (setup_retry != INVALID_ADDRESS)
            register_timer(kernel_timers, &closure_member(cw_aws_setup_retry, setup_retry, t),
                           CLOCK_ID_MONOTONIC, retry_backoff, false, 0, setup_retry);
    }
}

static boolean cw_aws_setup(void)
{
    status_handler completion = (status_handler)&cw.aws_setup_complete;
    if (!aws_metadata_available()) {
        apply(completion, timm("result", "AWS metadata not available"));
        return true;
    }
    merge m = allocate_merge(cw.h, completion);
    status_handler complete = apply_merge(m);
    cw.region_len = sizeof(cw.region);
    buffer_handler handler = closure(cw.h, cw_aws_metadata_handler, ss("region"), cw.region,
                                     &cw.region_len, apply_merge(m));
    if (handler == INVALID_ADDRESS)
        return false;
    aws_region_get(cw.h, handler);
    cw.hostname_len = sizeof(cw.hostname);
    handler = closure(cw.h, cw_aws_metadata_handler, ss("hostname"), cw.hostname, &cw.hostname_len,
                      apply_merge(m));
    if (handler == INVALID_ADDRESS)
        return false;
    aws_hostname_get(cw.h, handler);
    aws_cred_get(cw.h, init_closure(&cw.aws_cred_handler, cw_aws_cred_handler, apply_merge(m)));
    apply(complete, STATUS_OK);
    return true;
}

static void cw_metric_add_dimensions(buffer dest)
{
    bprintf(dest, ",\"Dimensions\":[{\"Name\":\"host\",\"Value\":\"%s\"}]",
            isstring(cw.hostname, cw.hostname_len));
}

static void cw_metrics_add_bytes(buffer dest, boolean first, sstring metric, u64 val)
{
    if (!first)
        push_u8(dest, ',');
    bprintf(dest, "{\"MetricName\":\"%s\",\"Unit\":\"Bytes\",\"Value\":%ld", metric, val);
    cw_metric_add_dimensions(dest);
    push_u8(dest, '}');
}

static void cw_metrics_add_percent(buffer dest, boolean first, sstring metric, int val)
{
    if (!first)
        push_u8(dest, ',');
    bprintf(dest, "{\"MetricName\":\"%s\",\"Unit\":\"Percent\",\"Value\":%d", metric, val);
    cw_metric_add_dimensions(dest);
    push_u8(dest, '}');
}

closure_function(1, 1, void, cw_metrics_vh,
                 boolean, parsed,
                 value v)
{
    bound(parsed) = true;
    if (http_resp_is_ok(v))
        return;
    buffer content = get_string(v, sym(content));
    if (content && (buffer_strstr(content, ss(AWS_ERR_TOKEN_EXPIRED)) >= 0)) {
        remove_timer(kernel_timers, &cw.metrics_timer, 0);
        aws_cred_get(cw.h, init_closure(&cw.aws_cred_handler, cw_aws_cred_handler,
                                        (status_handler)&cw.aws_setup_complete));
    } else {
        msg_err("%s: unexpected response %v", func_ss, v);
    }
}

closure_function(2, 1, input_buffer_handler, cw_metrics_ch,
                 buffer_handler, parser, boolean *, parsed,
                 buffer_handler out)
{
    buffer_handler parser = bound(parser);
    input_buffer_handler ibh = INVALID_ADDRESS;
    if (!out)
        goto exit;
    tuple req = allocate_tuple();
    if (req == INVALID_ADDRESS)
        goto exit;
    set(req, sym(url), alloca_wrap_cstring("/"));
    set(req, sym(host), alloca_wrap_buffer(cw.hostname, cw.hostname_len));
    aws_req_set_date(req, little_stack_buffer(16));
    set(req, sym(content-type), alloca_wrap_cstring("application/json"));
    set(req, sym(content-encoding), alloca_wrap_cstring("amz-1.0"));
    boolean success = false;
    heap phys = (heap)heap_physical(get_kernel_heaps());
    u64 total = heap_total(phys);
    u64 free = total - heap_allocated(phys);
    u64 cached = pagecache_get_occupancy();
    u64 available = free + cached;
    u64 used = total - available;
    string body = wrap_string_cstring("{\"Namespace\":\"CWAgent\",\"MetricData\":[");
    cw_metrics_add_bytes(body, true, ss("mem_available"), available);
    cw_metrics_add_percent(body, false, ss("mem_available_percent"), available * 100 / total);
    cw_metrics_add_bytes(body, false, ss("mem_cached"), cached);
    cw_metrics_add_bytes(body, false, ss("mem_free"), free);
    cw_metrics_add_bytes(body, false, ss("mem_total"), total);
    cw_metrics_add_bytes(body, false, ss("mem_used"), used);
    cw_metrics_add_percent(body, false, ss("mem_used_percent"), used * 100 / total);
    if (!buffer_write_cstring(body, "]}"))
        goto req_done;
    ibh = closure(cw.h, cw_log_meta_ibh, parser, bound(parsed), out);
    if (ibh == INVALID_ADDRESS)
        goto req_done;
    success = cw_aws_req_send(ss(CLOUDWATCH_SERVICE_NAME),
                              ss("GraniteServiceVersion20100801.PutMetricData"), req, body, out);
    if (!success) {
        deallocate_closure(ibh);
        ibh = INVALID_ADDRESS;
    }
  req_done:
    if (!success)
        deallocate_buffer(body);
    deallocate_value(req);
  exit:
    closure_finish();
    if (ibh == INVALID_ADDRESS)
        apply(parser, 0);
    return ibh;
}

static void cw_metrics_send(const ip_addr_t *server)
{
    if (!server)
        return;
    value_handler vh = closure(cw.h, cw_metrics_vh, false);
    if (vh == INVALID_ADDRESS)
        return;
    buffer_handler parser = allocate_http_parser(cw.h, false, vh);
    if (parser == INVALID_ADDRESS) {
        deallocate_closure(vh);
        return;
    }
    connection_handler ch = closure(cw.h, cw_metrics_ch, parser,
                                    &closure_member(cw_metrics_vh, vh, parsed));
    if (ch == INVALID_ADDRESS)
        goto dealloc_parser;
    status s = direct_connect(cw.h, (ip_addr_t *)server, 80, ch);
    if (is_ok(s))
        return;
    timm_dealloc(s);
    deallocate_closure(ch);
  dealloc_parser:
    apply(parser, 0);
}

closure_func_basic(timer_handler, void, cw_metrics_timer_handler,
                   u64 expiry, u64 overruns)
{
    if (overruns == timer_disabled)
        return;
    cw_connect(isstring(cw.servername, cw.servername_len), cw_metrics_send);
}

/* Console driver write(). console_write() calls this while holding the
   console write_lock, so it does nothing but copy the line into the store
   under log_lock: it allocates nothing, sends nothing, and logs nothing, and
   so cannot end up waiting for a lock that is held by something waiting for
   write_lock. */
static void cw_log_write(void *d, const char *s, bytes count)
{
    if (count == 0)
        return;
    if (count > CW_LOG_BUF_SIZE) {      /* keep the tail of a line too long to store whole */
        s += count - CW_LOG_BUF_SIZE;
        count = CW_LOG_BUF_SIZE;
    }
    u64 flags = spin_lock_irq(&cw.log_lock);
    u64 nrecs = cw.log_desc_tail - cw.log_desc_head;
    u64 nbytes = cw.log_byte_tail - cw.log_byte_head;
    if ((nrecs < CW_LOG_MAX_ENTRIES) && (count <= CW_LOG_BUF_SIZE - nbytes)) {
        u32 off = cw.log_byte_tail & CW_LOG_BUF_MASK;
        u64 first = MIN((u64)count, CW_LOG_BUF_SIZE - off);
        runtime_memcpy(cw.log_buf + off, s, first);
        if (first < count)
            runtime_memcpy(cw.log_buf, s + first, count - first);
        cw_log_rec r = &cw.log_recs[cw.log_desc_tail & CW_LOG_REC_MASK];
        r->t = kern_now(CLOCK_ID_REALTIME);
        r->off = off;
        r->len = count;
        cw.log_byte_tail += count;
        cw.log_desc_tail++;
    }   /* else the store is full and the line is dropped */
    spin_unlock_irq(&cw.log_lock, flags);
}

static void cw_log_connect(const ip_addr_t *server)
{
    if (server)
        tls_connect((ip_addr_t *)server, 443, (connection_handler)&cw.log_conn_handler);
    /* on DNS or connect failure the periodic flush timer retries */
}

static boolean cw_log_token_get(buffer resp, sstring label)
{
    int tok_start = buffer_strstr(resp, label);
    if (tok_start >= 0) {
        buffer_consume(resp, tok_start + label.len);
        tok_start = buffer_strchr(resp, '"');
        if (tok_start >= 0) {
            buffer_consume(resp, tok_start + 1);
            int tok_end = buffer_strchr(resp, '"');
            if (tok_end >= 0) {
                buffer_clear(cw.log_seq_token);
                return buffer_write(cw.log_seq_token, buffer_ref(resp, 0), tok_end);
            }
        }
    }
    return false;
}

/* The batch in flight was accepted, so release its records. Nothing else
   advances the head, which is what lets cw_log_post() read the records it
   ships without holding log_lock. */
static void cw_log_ack(void)
{
    spin_lock(&cw.lock);
    u64 pending = cw.log_pending;
    cw.log_pending = 0;
    u64 flags = spin_lock_irq(&cw.log_lock);
    u64 bytes = 0;
    for (u64 i = 0; i < pending; i++)
        bytes += cw.log_recs[(cw.log_desc_head + i) & CW_LOG_REC_MASK].len;
    cw.log_desc_head += pending;
    cw.log_byte_head += bytes;
    spin_unlock_irq(&cw.log_lock, flags);
    spin_unlock(&cw.lock);
}

closure_func_basic(value_handler, void, cw_log_vh,
                   value v)
{
    buffer content = get_string(v, sym(content));
    if (content) {
        if (cw_log_token_get(content, ss(CW_LOG_NEXT_SEQ_TOK))) {
            cw_log_ack();
        } else if (cw_log_token_get(content, ss(CW_LOG_EXP_SEQ_TOK))) {
            /* keep the batch; log_pending clears on connection close and the
               periodic timer resends at the next interval */
        } else if (buffer_strstr(content, ss(AWS_ERR_TOKEN_EXPIRED)) >= 0) {
            aws_cred_get(cw.h, init_closure(&cw.aws_cred_handler, cw_aws_cred_handler,
                         (status_handler)&cw.aws_setup_complete));
        } else {
            msg_err("%s: unexpected response %v", func_ss, v);
            cw_log_ack();
        }
    }
    cw.log_resp_recved = true;
}

closure_func_basic(input_buffer_handler, boolean, cw_log_in_handler,
                   buffer data)
{
    if (data) {
        status s = apply(cw.log_resp_parser, data);
        if (is_ok(s)) {
            if (cw.log_resp_recved) {
                apply(cw.log_out, 0);
                return true;
            }
        } else {
            msg_err("%s: failed to parse response: %v", func_ss, s);
            timm_dealloc(s);
            apply(cw.log_out, 0);
            return true;
        }
    } else {    /* connection closed */
        spin_lock(&cw.lock);
        cw.log_pending = 0;     /* records kept in the store; the timer resends them */
        cw.log_out = 0;
        spin_unlock(&cw.lock);
    }
    return false;
}

static void cw_log_post(void)
{
    /* Take the number of records to ship. They cannot move under us: the
       producer only writes past the tail, and the head advances in
       cw_log_ack(), which runs under cw.lock, held across this function. */
    u64 flags = spin_lock_irq(&cw.log_lock);
    u64 head = cw.log_desc_head;
    u64 pending = cw.log_desc_tail - head;
    spin_unlock_irq(&cw.log_lock, flags);
    if (pending == 0)
        return;
    tuple req = allocate_tuple();
    if (req == INVALID_ADDRESS)
        return;     /* the periodic flush timer retries */
    set(req, sym(url), alloca_wrap_cstring("/"));
    set(req, sym(host), alloca_wrap_buffer(cw.log_servername, cw.log_servername_len));
    aws_req_set_date(req, little_stack_buffer(16));
    set(req, sym(accept), alloca_wrap_cstring("application/json"));
    set(req, sym(content-type), alloca_wrap_cstring("application/x-amz-json-1.1"));
    boolean success = false;
    buffer body = allocate_buffer(cw.h, 512);
    if (body == INVALID_ADDRESS)
        goto req_dealloc;
    bprintf(body, "{\"logGroupName\":\"%b\",\"logStreamName\":\"%b\"", cw.log_group, cw.log_stream);
    if (buffer_length(cw.log_seq_token) > 0)
        bprintf(body, ",\"sequenceToken\":\"%b\"", cw.log_seq_token);
    if (!buffer_write_cstring(body, ",\"logEvents\":["))
        goto req_done;
    for (u64 i = 0; i < pending; i++) {
        cw_log_rec r = &cw.log_recs[(head + i) & CW_LOG_REC_MASK];
        if (i > 0)
            push_u8(body, ',');
        bprintf(body, "{\"timestamp\":%ld,\"message\":\"", msec_from_timestamp(r->t));
        for (u32 j = 0; j < r->len; j++) {
            /* Escape JSON special characters. */
            char c = cw.log_buf[(r->off + j) & CW_LOG_BUF_MASK];
            switch (c) {
            case '\n':
                if (!buffer_write_cstring(body, "\\n"))
                    goto req_done;
                break;
            case '"':
                if (!buffer_write_cstring(body, "\\\""))
                    goto req_done;
                break;
            case '/':
                if (!buffer_write_cstring(body, "\\/"))
                    goto req_done;
                break;
            case '\\':
                if (!buffer_write_cstring(body, "\\\\"))
                    goto req_done;
                break;
            case '\t':
                if (!buffer_write_cstring(body, "\\t"))
                    goto req_done;
                break;
            case '\r':
                if (!buffer_write_cstring(body, "\\r"))
                    goto req_done;
                break;
            case '\b':
                if (!buffer_write_cstring(body, "\\b"))
                    goto req_done;
                break;
            case '\f':
                if (!buffer_write_cstring(body, "\\f"))
                    goto req_done;
                break;
            default:
                push_u8(body, c);
            }
        }
        if (!buffer_write_cstring(body, "\"}"))
            goto req_done;
    }
    if (!buffer_write_cstring(body, "]}"))
        goto req_done;
    cw.log_resp_recved = false;
    success = cw_aws_req_send(ss(CLOUDWATCH_LOG_SERVICE_NAME), ss("Logs_20140328.PutLogEvents"),
                              req, body, cw.log_out);
  req_done:
    if (success)
        cw.log_pending = pending;
    else
        deallocate_buffer(body);
  req_dealloc:
    deallocate_value(req);
    /* on failure the periodic flush timer retries */
}

static void cw_log_send(void)
{
    /* called with cw.lock held */
    if (cw.log_pending != 0)        /* a PutLogEvents is in flight; wait for its response */
        return;
    if (cw_log_buffered() == 0)     /* nothing to ship this interval */
        return;
    if (!cw.log_out)
        cw_connect(isstring(cw.log_servername, cw.log_servername_len), cw_log_connect);
    else
        cw_log_post();
}

closure_func_basic(connection_handler, input_buffer_handler, cw_log_conn_handler,
                   buffer_handler out)
{
    input_buffer_handler ibh;
    spin_lock(&cw.lock);
    if (out && !cw.log_out) {
        cw.log_out = out;
        cw_log_post();
        ibh = (input_buffer_handler)&cw.log_in_handler;
    } else {
        ibh = INVALID_ADDRESS;      /* the periodic flush timer retries */
    }
    spin_unlock(&cw.lock);
    return ibh;
}

closure_func_basic(timer_handler, void, cw_log_timer_handler,
                   u64 expiry, u64 overruns)
{
    if (overruns == timer_disabled)
        return;
    spin_lock(&cw.lock);
    if (cw.log_inited)
        cw_log_send();
    spin_unlock(&cw.lock);
}

int init(status_handler complete)
{
    tuple root = get_root_tuple();
    if (!root)
        return KLIB_INIT_FAILED;
    tuple cw_config = get_tuple(root, sym(cloudwatch));
    if (!cw_config)
        return KLIB_INIT_OK;
    cw.h = heap_locked(get_kernel_heaps());
    boolean cw_config_empty = true;
    value metrics_interval = get(cw_config, sym(mem_metrics_interval));
    if (metrics_interval) {
        u64 interval;
        if (!u64_from_value(metrics_interval, &interval)) {
            msg_err("CloudWatch: invalid memory metrics interval");
            return KLIB_INIT_FAILED;
        }
        cw.metrics_interval = seconds(interval);
        cw_config_empty = false;
    } else {
        cw.metrics_interval = 0;
    }
    if (cw.metrics_interval) {
        init_timer(&cw.metrics_timer);
        init_closure_func(&cw.metrics_timer_handler, timer_handler, cw_metrics_timer_handler);
    }
    tuple logging = get_tuple(cw_config, sym(logging));
    if (logging) {
        cw.log_group = get_string(logging, sym(log_group));
        if (!cw.log_group) {
            cw.log_group = get(get_environment(), sym(IMAGE_NAME));
            if (!cw.log_group)
                cw.log_group = get(root, sym(program));
        }
        cw.log_stream = get_string(logging, sym(log_stream));
        cw.log_seq_token = allocate_buffer(cw.h, 64);
        assert(cw.log_seq_token != INVALID_ADDRESS);
        cw.log_buf = allocate(cw.h, CW_LOG_BUF_SIZE);
        assert(cw.log_buf != INVALID_ADDRESS);
        cw.log_recs = allocate(cw.h, CW_LOG_MAX_ENTRIES * sizeof(struct cw_log_rec));
        assert(cw.log_recs != INVALID_ADDRESS);
        spin_lock_init(&cw.log_lock);
        cw.log_enabled = true;
        init_closure_func(&cw.log_conn_handler, connection_handler, cw_log_conn_handler);
        init_closure_func(&cw.log_in_handler, input_buffer_handler, cw_log_in_handler);
        cw.log_resp_parser = allocate_http_parser(cw.h, false,
                                                  init_closure_func(&cw.log_vh, value_handler,
                                                                          cw_log_vh));
        assert(cw.log_resp_parser != INVALID_ADDRESS);
        init_timer(&cw.log_timer);
        init_closure_func(&cw.log_timer_handler, timer_handler, cw_log_timer_handler);
        cw.log_driver.write = cw_log_write;
        cw.log_driver.name = ss("cloudwatch");
        cw.log_driver.disabled = false;
        attach_console_driver(&cw.log_driver);
        cw_config_empty = false;
    }
    if (!cw_config_empty) {
        spin_lock_init(&cw.lock);
        spin_lock_init(&cw.cred_lock);
        init_closure(&cw.aws_setup_complete, cw_aws_setup_complete, seconds(1));
        if (!cw_aws_setup())
            return KLIB_INIT_FAILED;
    }
    return KLIB_INIT_OK;
}

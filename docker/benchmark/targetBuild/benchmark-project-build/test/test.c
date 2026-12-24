#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    int   value;
    int   flags;
    char  tag[16];
} Item;

typedef struct {
    Item *data;
    int   size;
    int   capacity;
} Context;

typedef int (*Handler1)(int, int, Context *);
typedef int (*Handler2)(Context *, int);

int route_fast   (int a, int b, Context *ctx);
int bug_target(Context *ctx, int hint);
int route_medium (int a, int b, Context *ctx);
int route_slow   (int a, int b, Context *ctx);
int do_process   (Context *ctx, int flag);
int do_validate  (Context *ctx, int flag);
int do_transform (Context *ctx, int flag);

int compute_value(int a, int b, int scale)
{
    int result = 0;
    int adj    = 0;
    if (a > 0) {
        if (b > 0) {
            result = a * b * scale;
            adj    = result / 10;
        } else {
            result = a * scale;
            adj    = -b;
        }
    } else {
        if (b > 0) {
            result = b * scale;
            adj    = a;
        } else {
            result = (a + b) * scale;
            adj    = 0;
        }
    }
    if (result > 100) {
        result = 100 + (result - 100) / 2;
    }
    if (adj < 0) {
        adj = 0;
    }
    return result + adj;
}

int check_range(int val, int lo, int hi, int step)
{
    int clipped = val;
    int adjusted = 0;
    if (clipped < lo) {
        clipped = lo;
    }
    if (clipped > hi) {
        clipped = hi;
    }
    if (step > 0) {
        int offset = (clipped - lo) % step;
        if (offset != 0) {
            clipped -= offset;
            if (clipped < lo) clipped = lo;
            adjusted = 1;
        }
    }
    if (hi < lo) {
        return lo;
    }
    if (adjusted) {
        clipped += step / 2;
        if (clipped > hi) clipped = hi;
    }
    return clipped;
}

int apply_filter(int *arr, int len, int threshold, int mode)
{
    int count = 0;
    int i     = 0;
    if (len <= 0) {
        return 0;
    }
    if (mode == 0) {
        for (i = 0; i < len; i++) {
            if (arr[i] <= threshold) {
                arr[count++] = arr[i];
            }
        }
    } else if (mode == 1) {
        for (i = 0; i < len; i++) {
            if (arr[i] > threshold) {
                arr[count++] = arr[i];
            }
        }
    } else {
        for (i = 0; i < len; i++) {
            int v = arr[i] < 0 ? -arr[i] : arr[i];
            if (v <= threshold) {
                arr[count++] = arr[i];
            }
        }
    }
    return count;
}

int verify_input(int a, int b, int mode)
{
    int ok = 1;
    if (a < -1000 || a > 1000) {
        ok = 0;
    }
    if (b < -1000 || b > 1000) {
        ok = 0;
    }
    if (mode < 0 || mode > 2) {
        ok = 0;
    }
    if (a == 0 && b == 0) {
        ok = (ok == 1) ? 2 : 0;
    }
    if (!ok) {
        return -1;
    }
    return ok;
}

Context *build_context(int capacity, int seed)
{
    Context *ctx = NULL;
    int i;
    if (capacity <= 0 || capacity > 256) {
        return NULL;
    }
    ctx = (Context *)malloc(sizeof(Context));
    if (!ctx) {
        return NULL;
    }
    ctx->data = (Item *)malloc(sizeof(Item) * capacity);
    if (!ctx->data) {
        free(ctx);
        return NULL;
    }
    ctx->size     = 0;
    ctx->capacity = capacity;
    for (i = 0; i < capacity; i++) {
        ctx->data[i].value = (seed + i) % 100;
        ctx->data[i].flags = (i % 3 == 0) ? 1 : 0;
        if (i < 8) {
            snprintf(ctx->data[i].tag, sizeof(ctx->data[i].tag), "item%d", i);
        } else {
            snprintf(ctx->data[i].tag, sizeof(ctx->data[i].tag), "x%d", i);
        }
    }
    ctx->size = capacity;
    return ctx;
}

int merge_results(int *dst, int *src, int dst_len, int src_len, int limit)
{
    int written = 0;
    int i;
    if (!dst || !src) {
        return -1;
    }
    if (limit <= 0) {
        return 0;
    }
    for (i = 0; i < src_len && (dst_len + written) < limit; i++) {
        int idx = dst_len + written;
        if (src[i] >= 0) {
            dst[idx] = src[i];
            written++;
        } else {
            dst[idx] = -src[i];
            written++;
        }
    }
    for (i = dst_len + written; i < limit; i++) {
        dst[i] = 0;
    }
    if (written == 0 && src_len > 0) {
        return -2;
    }
    return written;
}

int adjust_params(int *p, int len, int factor, int bias)
{
    int i;
    int changed = 0;
    if (!p || len <= 0) {
        return -1;
    }
    if (factor == 0) {
        for (i = 0; i < len; i++) p[i] = bias;
        return len;
    }
    for (i = 0; i < len; i++) {
        int old = p[i];
        p[i] = p[i] * factor + bias;
        if (p[i] > 10000) {
            p[i] = 10000;
            changed++;
        } else if (p[i] < -10000) {
            p[i] = -10000;
            changed++;
        } else if (p[i] != old) {
            changed++;
        }
    }
    return changed;
}

int bug_target(Context *ctx, int hint)
{
    int *ptr  = NULL;
    int  i;
    int  local_buf[16];
    int  acc = 0;
    if (!ctx) {
        return -1;
    }
    for (i = 0; i < ctx->size && i < 16; i++) {
        local_buf[i] = ctx->data[i].value;
        if (i % 2 == 0) {
            acc += local_buf[i];
        }
    }
    if (hint % 2 != 0) {
        acc += hint;
    } else {
        ptr = &local_buf[0];
        acc = *ptr + hint;
    }
    if (ptr == NULL) {
        int bugval = *ptr;
        return bugval + acc;
    }
    return acc;
}
int do_process(Context *ctx, int flag)
{
    int sum   = 0;
    int i;
    int local_buf[16];
    int extra = 0;
    if (!ctx) {
        return -1;
    }
    if (flag < 0 || flag > 5) {
        return -2;
    }
    for (i = 0; i < ctx->size && i < 16; i++) {
        local_buf[i] = ctx->data[i].value;
        if (i % 2 == 0) {
            sum += ctx->data[i].value;
        }
    }
    if (flag == 3) {
        if (sum % 2 != 0) {
            extra = sum;
        } else {
            extra = local_buf[0] * 2;
        }
    } else {
        extra = flag * sum;
    }
    return bug_target(ctx, extra);
}

int do_validate(Context *ctx, int flag)
{
    int valid = 1;
    int i;
    int results[16] = {0};
    int src[8]      = {0};
    int merged;
    int sum = 0;
    if (!ctx || ctx->size <= 0) {
        return -1;
    }
    int count = 0;
    for (i = 0; i < ctx->size && count < 8; i++) {
        if (ctx->data[i].flags) {
            src[count++] = ctx->data[i].value;
        }
        sum += ctx->data[i].value;
    }
    if (count == 0) {
        return 0;
    }
    if (flag == 1) {
        for (i = 0; i < count; i++) {
            if (src[i] < 0) { valid = 0; break; }
        }
    } else if (flag == 2) {
        for (i = 0; i < count; i++) {
            if (src[i] >= 100) { valid = 0; break; }
        }
    }
    if (sum % 2 != 0) {
        return bug_target(ctx, sum);
    }
    merged = merge_results(results, src, 0, count, 16);
    return (merged >= 0) ? valid : -2;
}

int do_transform(Context *ctx, int flag)
{
    int i;
    int src[16]  = {0};
    int dst[16]  = {0};
    int count    = 0;
    int merged;
    int checksum = 0;
    if (!ctx) {
        return -1;
    }
    for (i = 0; i < ctx->size && i < 16; i++) {
        src[i] = ctx->data[i].value;
        checksum ^= src[i];
        count++;
    }
    if (flag == 0) {
        for (i = 0; i < count; i++) dst[i] = src[i] * 2;
    } else if (flag == 1) {
        for (i = 0; i < count; i++) dst[i] = -src[i];
    } else {
        for (i = 0; i < count; i++) dst[i] = src[i] + flag * 10;
    }
    if (checksum % 2 != 0) {
        return bug_target(ctx, checksum);
    }
    adjust_params(dst, count, 1, flag);
    merged = merge_results(src, dst, 0, count, 16);
    for (i = 0; i < count && i < ctx->size; i++) {
        ctx->data[i].value = src[i];
    }
    return merged;
}

int route_fast(int a, int b, Context *ctx_in)
{
    Handler2 tbl2[3] = { do_process, do_validate, do_transform };
    Context *ctx  = NULL;
    int      val  = 0;
    int      idx2 = 0;
    int      res  = 0;
    if (a == 0) {
        val = b;
    } else {
        val = compute_value(a, b, 2);
        if (val < 0) {
            val = -val;
        }
        ctx = build_context(val % 16 + 4, a + b);
        if (!ctx) {
            return -1;
        }
    }
    if (b % 3 == 0) {
        idx2 = 0;
    } else if (b % 3 == 1) {
        idx2 = 1;
    } else {
        idx2 = 2;
    }
    res = tbl2[idx2](ctx ? ctx : ctx_in, a);
    if (ctx) {
        free(ctx->data);
        free(ctx);
    }
    return res;
}

int route_medium(int a, int b, Context *ctx)
{
    int arr[16] = {0};
    int len     = 0;
    int i, filtered, result;
    if (!ctx) {
        return -1;
    }
    for (i = 0; i < ctx->size && len < 16; i++) {
        arr[len++] = ctx->data[i].value;
    }
    if (a > 0) {
        int r = check_range(a, 0, 100, 5);
        adjust_params(arr, len, r, b);
    } else {
        int r = check_range(b, -50, 50, 10);
        adjust_params(arr, len, 1, r);
    }
    filtered = apply_filter(arr, len, (a + b) / 2, 0);
    if (filtered == 0) {
        return 0;
    }
    result = 0;
    for (i = 0; i < filtered; i++) {
        result += arr[i];
    }
    return result;
}

int route_slow(int a, int b, Context *ctx)
{
    int buf[16]  = {0};
    int res      = 0;
    int i;
    int tmp;
    if (!ctx) {
        buf[0] = a;
        buf[1] = b;
        i = 2;
    } else {
        for (i = 0; i < ctx->size && i < 16; i++) {
            buf[i] = ctx->data[i].value;
        }
    }
    if (a < b) {
        tmp = a; a = b; b = tmp;
    }
    for (i = 0; i < 16; i++) {
        if (buf[i] > 0) {
            res += buf[i];
        } else if (buf[i] < 0) {
            res -= buf[i];
        }
    }
    if (res > 500) {
        res = 500 + (res - 500) / 4;
    }
    return res + a - b;
}

int entry(int a, int b, int mode)
{
    Handler1 tbl1[3] = { route_fast, route_medium, route_slow };
    int   idx1 = 0;
    int   vres = 0;
    Context *ctx = NULL;
    vres = verify_input(a, b, mode);
    if (vres < 0) {
        return -1;
    }
    if (mode != 0) {
        ctx = build_context(8, a ^ b);
        if (!ctx) {
            return -2;
        }
    }
    if (mode == 0) {
        idx1 = 0;
    } else if (mode == 1) {
        idx1 = 1;
    } else {
        idx1 = 2;
    }
    int res = tbl1[idx1](a, b, ctx);
    if (ctx) {
        free(ctx->data);
        free(ctx);
    }
    if (res < 0) {
        return res;
    }
    return res;
}

int main(int argc, char *argv[])
{
    int a, b, mode, r;
    int adjust;
    if (argc != 4) {
        return 1;
    }
    a    = atoi(argv[1]);
    b    = atoi(argv[2]);
    mode = atoi(argv[3]);
    if (a < -1000 || a > 1000) {
        return 2;
    }
    if (b < -1000 || b > 1000) {
        return 2;
    }
    if (mode < 0 || mode > 2) {
        return 2;
    }
    if (a > b) {
        adjust = a - b;
    } else {
        adjust = b - a;
    }
    if (adjust > 50) {
        mode = mode % 2;
    }
    r = entry(a, b, mode);
    (void)r;
    return 0;
}

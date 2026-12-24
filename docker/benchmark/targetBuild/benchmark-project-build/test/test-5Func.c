#include <stdio.h>
#include <stdlib.h>

int  validate_data(int x, int y);
int  compute_result(int a, int b, int mode);
int  check_threshold(int value, int limit, int strict);
void handle_output(int result, int error_code, int severity);
void process_input(int p, int q, int mode, int limit);

int validate_data(int x, int y) {
    int status = 0;
    int temp   = 0;
    if (x < 0) {
        x = -x;
        status |= 0x01;
    } else {
        status |= 0x02;
    }
    if (y == 0) {
        return -1;          
    }
    if (x > 1000) {
        if (x > 5000) {
            status |= 0x10;
            temp = x / 5000;
        } else {
            temp = x / 1000;
        }
        status |= 0x04;
    } else {
        temp = x;
    }
    if (y < 0) {
        y = -y;
        status |= 0x08;
    }
    if (temp > 0 && y > 0) {
        if ((temp % y) == 0) {
            status |= 0x20;
        } else {
            status &= ~0x20;
        }
    }
    return status;
}

int compute_result(int a, int b, int mode) {
    int result = 0;
    int carry  = 0;
    if (mode == 0) {
        result = a + b;
        if (result < 0) {
            carry  = 1;
            result = 0;
        }
    } else if (mode == 1) {
        result = a - b;
        if (result < -10000) {
            result = -10000;
        }
    } else if (mode == 2) {
        if (b == 0) {
            result = 0;
        } else {
            result = a * b;
            if (result / b != a) {
                carry  = 1;
                result = a;         
            }
        }
    } else {
        if (b == 0) {
            return -9999;
        }
        result = a / b;
        if ((a % b) != 0) {
            result += 1;
        }
    }
    if (carry) {
        if (result == 0) {
            result = -1;
        } else {
            result = result > 0 ? result : -result;
        }
    }
    if (result > 32767) {
        result = 32767;
    }
    return result;
}

int check_threshold(int value, int limit, int strict) {
    int score    = 0;
    int adjusted = value;
    if (value < 0) {
        adjusted = 0;
    }
    if (strict) {
        if (adjusted > limit) {
            score = -1;
            if (adjusted > limit * 2) {
                score = -2;
            }
        } else {
            score = 1;
            if (adjusted == limit) {
                score = 0;
            }
        }
    } else {
        if (adjusted > limit + 10) {
            score = -1;
        } else if (adjusted > limit) {
            score = 0;              
        } else {
            score = 1;
        }
    }
    if (score > 0 && adjusted == 0) {
        score = 0;                  
    }
    return score;
}

void handle_output(int result, int error_code, int severity) {
    int output_val   = result;
    int error_detected = 0;
    if (result < -9000) {
        output_val     = 0;
        error_detected = 1;
    } else if (result == 0) {
        output_val = 0;
    } else {
        output_val = result;
    }
    if (error_code != 0) {
        error_detected = 1;
        if (error_code < 0) {
            output_val = -1;
        }
    }
    if (error_detected) {
        if (severity > 0) {
            int fatal_condition = 0;
            if (severity >= 3) {
                fatal_condition = 1;
            } else if (severity == 2) {
                if (output_val < 0) {
                    fatal_condition = 1;
                }
            } else {
                fatal_condition = 0;
            }
            if (fatal_condition) {
                crash_bug:
                    *((volatile int *)0) = output_val;
            }
            printf("[WARN] error detected, severity=%d, val=%d\n",
                   severity, output_val);
        } else {
            printf("[INFO] suppressed error, code=%d\n", error_code);
        }

    } else {
        printf("[OK] result=%d\n", output_val);
    }
    if (output_val > 10000) {
        printf("[CLIP] output clipped\n");
    }
    return;
}

void process_input(int p, int q, int mode, int limit) {
    int val_status = 0;
    int comp_val   = 0;
    int thr_score  = 0;
    int err_code   = 0;
    int sev        = 0;
    if (p > 10000 || p < -10000) {
        p = p > 0 ? 10000 : -10000;
    }
    val_status = validate_data(p, q);
    if (val_status < 0) {
        err_code = val_status;
        comp_val = 0;
    } else {
        comp_val = compute_result(p, q, mode);
        if (comp_val == -9999) {
            err_code = -2;
            comp_val = 0;
        }
    }
    thr_score = check_threshold(comp_val, limit, /*strict=*/1);
    if (thr_score < -1) {
        sev = 3;            
    } else if (thr_score < 0) {
        sev = 2;            
    } else if (thr_score == 0) {
        sev = 1;            
    } else {
        sev = 0;            
    }
    handle_output(comp_val, err_code, sev);
    return;
}

int main(int argc, char *argv[]) {
    int p    = 0;
    int q    = 0;
    int mode = 0;
    int lim  = 100;
    if (argc >= 2) {
        p = atoi(argv[1]);
    }
    if (argc >= 3) {
        q = atoi(argv[2]);
        if (q == 0) {
            q = 1;
        }
    } else {
        q = 1;
    }
    if (argc >= 4) {
        mode = atoi(argv[3]);
        if (mode < 0 || mode > 3) {
            mode = 0;
        }
    }
    if (argc >= 5) {
        lim = atoi(argv[4]);
        if (lim <= 0) {
            lim = 1;
        }
    }
    process_input(p, q, mode, lim);
    return 0;
}

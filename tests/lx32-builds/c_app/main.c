#include "calc.h"
#include <math.h>
#include <pthread.h>
#include <stdio.h>

struct WorkerArg {
    double a;
    double b;
    double result;
};

static void *worker(void *ptr) {
    struct WorkerArg *arg = (struct WorkerArg *)ptr;
    arg->result = lx32_hypotenuse(arg->a, arg->b);
    return NULL;
}

int main(void) {
    struct WorkerArg arg = { 3.0, 4.0, 0.0 };
    pthread_t th;
    if (pthread_create(&th, NULL, worker, &arg) != 0) {
        fprintf(stderr, "pthread_create failed\n");
        return 1;
    }
    if (pthread_join(th, NULL) != 0) {
        fprintf(stderr, "pthread_join failed\n");
        return 2;
    }
    if (fabs(arg.result - 5.0) > 1e-9) {
        fprintf(stderr, "bad result: %f\n", arg.result);
        return 3;
    }
    printf("LX32_C_APP_RESULT=%.1f\n", arg.result);
    return 0;
}

#!/bin/bash -e
SCRIPT_DIR=$(dirname $(realpath $0))
# IMAGE_PREFIX=dcfuzz_bench_remain6
IMAGE_PREFIX=dcfuzz_bench_cjpeg2
# IMAGE_PREFIX=dcfuzz_bench11_1
FUZZER_PREFIX=fuzzer_base3

fuzzer_list=(
    # asan
    # asan_remain
    # aflgo
    # aflgo_remain
    # windranger
    # windranger_remain
    # dafl
    dafl_remain
    # patch
    # coverage
    # score    
    # native
    # native_remain
    # dominator_new
    # dominator_new_remain
    # dominator_newcheck    
    # selectfuzz
)

pushd .
cd $SCRIPT_DIR

build_args=()

if [ ! -z "$NO_CACHE" ]; then
    build_args+=('--no-cache')
fi

if [ ! -z "$1" ]; then
    fuzzer=$1
    if [ -e $fuzzer/Dockerfile ]; then
        echo "$fuzzer Dockerfile exists; start build for $fuzzer"
        docker build \
               --build-arg FUZZER_PREFIX=$FUZZER_PREFIX \
               --build-arg BENCHMARK_PREFIX=$IMAGE_PREFIX \
               -t $IMAGE_PREFIX/$fuzzer \
               -f $fuzzer/Dockerfile \
               "${build_args[@]}" \
               .
    else
        echo "$fuzzer Dockerfile does not exist!"
        exit 1
    fi
else
    for fuzzer in "${fuzzer_list[@]}"
    do
        if [ -e $fuzzer/Dockerfile ]; then
            echo "$fuzzer Dockerfile exists; start build for $fuzzer"
            docker build \
                   --build-arg FUZZER_PREFIX=$FUZZER_PREFIX \
                   --build-arg BENCHMARK_PREFIX=$IMAGE_PREFIX \
                   -t $IMAGE_PREFIX/$fuzzer \
                   -f $fuzzer/Dockerfile \
                   "${build_args[@]}" \
                   .
        else
            echo "$fuzzer Dockerfile does not exist!"
            exit 1
        fi
    done
fi

popd

wait

#!/bin/bash

URL="https://github.com/libjpeg-turbo/libjpeg-turbo/archive/refs/tags/2.0.4.zip"
DIRNAME="libjpeg-turbo-2.0.4"
ARCHIVE=$DIRNAME".zip"

cp -a /benchmark/project/libjpeg-2.0.4/libjpeg-turbo-2.0.4 ./
cd $DIRNAME
cmake -G"Unix Makefiles" || exit 1
make || exit 1
cd ../
cp $DIRNAME/cjpeg-static ./cjpeg || exit 1

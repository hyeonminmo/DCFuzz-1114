#!/bin/bash
URL="https://gcc.gnu.org/ftp/binutils/releases/binutils-2.27.tar.gz"
DIRNAME="binutils-2.27"
ARCHIVE=$DIRNAME".tar.gz"
CONFIG_OPTIONS="--disable-shared --disable-gdb \
                 --disable-libdecnumber --disable-readline \
                 --disable-sim --disable-ld"

cp -a /benchmark/project/binutils-2.27/binutils-2.27 ./
cd $DIRNAME
./configure $CONFIG_OPTIONS || exit 1
## Parallel building according to https://github.com/aflgo/aflgo/issues/59
## Altohough an issue with parallel building is observed in libxml (https://github.com/aflgo/aflgo/issues/41), 
## We have not yet encountered a problem with binutils.
make -j || exit 1
cd ../
cp $DIRNAME/binutils/strip-new ./strip || exit 1

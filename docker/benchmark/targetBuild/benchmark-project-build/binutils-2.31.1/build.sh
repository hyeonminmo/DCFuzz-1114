#!/bin/bash
URL="https://gcc.gnu.org/ftp/binutils/releases/binutils-2.31.1.tar.gz"
DIRNAME="binutils-2.31.1"
ARCHIVE=$DIRNAME".tar.gz"
CONFIG_OPTIONS="--build=i686-linux --disable-shared --disable-gdb \
                 --disable-libdecnumber --disable-readline \
                 --disable-sim --disable-ld"

echo "*********************binutils-2.31.1*************************"
cp -a /benchmark/project/binutils-2.31.1/binutils-2.31.1 ./
cd $DIRNAME
./configure $CONFIG_OPTIONS || exit 1
## Parallel building according to https://github.com/aflgo/aflgo/issues/59
## Altohough an issue with parallel building is observed in libxml (https://github.com/aflgo/aflgo/issues/41), 
## We have not yet encountered a problem with binutils.
make -j || exit 1
cd ../
cp $DIRNAME/binutils/objdump ./objdump || exit 1

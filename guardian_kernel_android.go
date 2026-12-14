//go:build android

package main

// v30：安卓内核不再内嵌进 Go 二进制释放到数据目录执行（SELinux 拒，
// 真机 permission denied）。内核以 libmihomo.so 随 APK 装进
// nativeLibraryDir，安卓壳通过 HG_KERNEL_PATH 环境变量把路径传进来。
var embeddedKernelZip []byte
var embeddedKernelGz []byte

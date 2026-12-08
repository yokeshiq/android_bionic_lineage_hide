/*
 * Copyright (C) 2015 The Android Open Source Project
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *  * Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 * OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
 * AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT
 * OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>

extern "C" int __faccessat(int, const char*, int);


#include <sys/syscall.h>

static inline bool is_whitelisted_app_uid(uid_t uid) {
  if (uid < 10000 || uid >= 90000) {
    return true;
  }
  static uid_t s_cached_uid = static_cast<uid_t>(-1);
  static int s_cached_allow = 0;
  if (s_cached_uid == uid) {
    return s_cached_allow == 1;
  }
  char cmdline[128] = {0};
  int fd = static_cast<int>(syscall(__NR_openat, AT_FDCWD, "/proc/self/cmdline", O_RDONLY | O_CLOEXEC, 0));
  if (fd >= 0) {
    ssize_t n = read(fd, cmdline, sizeof(cmdline) - 1);
    close(fd);
    if (n > 0) {
      cmdline[n] = '\0';
      if (strncmp(cmdline, "com.tencent.tmgp.", 17) == 0 ||
          strncmp(cmdline, "bin.mt.plus", 11) == 0) {
        s_cached_uid = uid;
        s_cached_allow = 1;
        return true;
      }
      if (strncmp(cmdline, "app_process", 11) != 0 &&
          strncmp(cmdline, "zygote", 6) != 0 &&
          strncmp(cmdline, "usap", 4) != 0) {
        s_cached_uid = uid;
        s_cached_allow = 0;
      }
    }
  }
  return false;
}

// 判定并拦截三方应用刺探 LineageOS 专有静态节点、sepolicy 策略与 idmap 缓存
static inline bool is_lineage_static_node(const char* pathname) {
  if (pathname == nullptr || is_whitelisted_app_uid(getuid())) {
    return false; // 系统特权进程（UID < 10000）直接放行
  }

  // 2. 进程白名单：放行桌面、系统UI、设置以及 Lineage 自带进程
  const char* prog = getprogname();
  if (prog != nullptr) {
    if (strstr(prog, "launcher") != nullptr ||
        strncmp(prog, "org.lineageos.", 14) == 0 ||
        strncmp(prog, "org.uwuaosp.", 12) == 0 ||
        strncmp(prog, "com.tencent.tmgp.", 17) == 0 ||
        strncmp(prog, "bin.mt.plus", 11) == 0 ||
        strncmp(prog, "zygote", 6) == 0 ||
        strncmp(prog, "usap", 4) == 0 ||
        strstr(prog, "_zygote") != nullptr ||
        strcmp(prog, "com.android.systemui") == 0 ||
        strcmp(prog, "com.android.settings") == 0) {
      return false;
    }
  }

  // 1. 放行应用私有数据目录，但严禁放行 /data/resource-cache/ 下的 Lineage idmap 缓存
  if (strncmp(pathname, "/data/", 6) == 0) {
    if (strstr(pathname, "resource-cache") != nullptr &&
        strcasestr(pathname, "lineage") != nullptr) {
      return true; // 拦截 /data/resource-cache/*lineage*
    }
    return false;
  }

  // 3. 拦截三方应用刺探 SELinux 策略规则文件（阻断 ROM detected (a)）
  if (strstr(pathname, "/etc/selinux/") != nullptr) {
    return true;
  }

  // 4. 拦截系统分区中的 Lineage 专有特征文件与 Overlay APK
  if (strcasestr(pathname, "lineage") != nullptr) {
    return true;
  }
  if (strstr(pathname, "addon.d") != nullptr) {
    return true;
  }
  if (strstr(pathname, "hwservice_contexts") != nullptr) {
    return true;
  }
  if (strstr(pathname, "platform-infinity") != nullptr ||
      strcasestr(pathname, "uwuSettingsExt") != nullptr ||
      strcasestr(pathname, "InfinitySuite") != nullptr) {
    return true;
  }

  return false;
}

int faccessat(int dirfd, const char* pathname, int mode, int flags) {
  if (is_lineage_static_node(pathname)) {
    errno = ENOENT;
    return -1;
  }

  // "The mode specifies the accessibility check(s) to be performed,
  // and is either the value F_OK, or a mask consisting of the
  // bitwise OR of one or more of R_OK, W_OK, and X_OK."
  if ((mode != F_OK) && ((mode & ~(R_OK | W_OK | X_OK)) != 0) &&
      ((mode & (R_OK | W_OK | X_OK)) == 0)) {
    errno = EINVAL;
    return -1;
  }

  if (flags != 0) {
    errno = EINVAL;
    return -1;
  }

  return __faccessat(dirfd, pathname, mode);
}

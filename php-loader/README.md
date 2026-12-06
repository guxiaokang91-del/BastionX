# BastionX PHP Loader（PHP 源码文件加密与内存解密执行扩展）

基于 **BastionX v2.0 AEAD-SIV（24 轮，256 位密钥，256 位认证标签）** 的 PHP 8.x 源码保护方案：
- 加密后的 `.php` 文件在无扩展环境下仅提示 `BastionX Loader extension required.`，不泄露任何源码或二进制乱码；
- 加载 `bastionx_loader.so` 扩展后，在 Zend 引擎 `zend_compile_file` 阶段**纯内存解密并校验签名**，编译为 `zend_op_array` 后立即 `BastionX_SecureZero` 清零明文内存，**全程不落地明文**；
- 支持**授权过期时间（`--expire`）**，且过期时间与文件头通过 AEAD `AD` 绑定，篡改任意 1 字节立即拒绝执行；
- 支持**编译期硬编码密钥**（生产推荐，服务器磁盘不留任何密钥文件）或 `php.ini` 系统级配置 `bastionx_loader.key`。

---

## 1. 编译安装（Linux / 宝塔面板通用）

```bash
cd php-loader
phpize
./configure --enable-bastionx_loader

# 方式 A：开发测试版（从 php.ini 读取 bastionx_loader.key）
make -j$(nproc)

# 方式 B：商业生产版（将 64 位十六进制密钥直接硬编码进 .so，磁盘无需保存密钥）
make -j$(nproc) EXTRA_CXXFLAGS='-DBXPHP_EMBEDDED_KEY_HEX="\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""'

sudo make install
```

在 `php.ini` 中启用：

```ini
extension=bastionx_loader.so
; 若使用方式 A，配置 64 位十六进制密钥（方式 B 可省略此行）
bastionx_loader.key="你的64位十六进制密钥"
```

---

## 2. 加密 PHP 源码文件

```bash
# 生成 256 位随机密钥
php php-loader/bxphp_encrypt.php --genkey

# 加密单个 PHP 文件（永久有效）
php php-loader/bxphp_encrypt.php --in=app.php --out=app_enc.php --key=<64位十六进制密钥>

# 加密并设置授权过期时间（Unix 时间戳，防篡改）
php php-loader/bxphp_encrypt.php --in=app.php --out=app_enc.php --key=<64位十六进制密钥> --expire=1893456000
```

---

## 3. 验证运行

```bash
# 未加载扩展：拒绝执行，输出 BastionX Loader extension required.
php app_enc.php

# 加载扩展：透明内存解密并正常运行
php -d extension=php-loader/modules/bastionx_loader.so -d bastionx_loader.key=<64位十六进制密钥> app_enc.php
```

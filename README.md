# BastionX v2.0 — 加强加密跨平台对称密码算法库

BastionX v2.0 是在开源算法库 [Bastion 棱堡](https://github.com/fzxx/Bastion/) 的基础上，针对密码学余量、密钥扩展单射性、RFC 2104 可证明安全 HMAC、256 位密钥承诺 AEAD、抗 Nonce 重用 AEAD-SIV 以及全常量时间/内存清零实现的**全面安全加强版本**。

## 目录结构

- `SPECIFICATION.md` — BastionX v2.0 完整数学与工程规范
- `vectors/test_vectors.json` — 权威跨平台测试向量（所有语言逐字节一致）
- `js/BastionX.js` — 零依赖 UMD 模块（浏览器 + Node.js）
- `python/bastionx.py` — 零依赖纯 Python 3 实现
- `cpp/BastionX.h`, `cpp/BastionX.cpp` — 零依赖 C++17 跨平台实现（Windows/Linux/macOS）
- `go/bastionx/bastionx.go` — 零依赖 Go 实现
- `rust/src/lib.rs` — 零依赖 Rust 实现
- `php/BastionX.php` — 零依赖纯 PHP 7.4+/8.x 业务数据加解密实现
- `php-loader/` — PHP 8.x 源码文件加密工具（`bxphp_encrypt.php`）+ C++ 内存解密执行扩展（`bastionx_loader.so`）

## 核心安全增强

1. **24 轮 SPN+ARX+CrossMix 核心**：轮数由 16 提升至 24 轮；每轮新增 `CrossMix` 跨通道双向耦合；奇偶轮交替使用 XOR 与模 $2^{32}$ 加法注入轮密钥。
2. **双射密钥扩展 + 4 个独立 $\text{GF}(2^8)$ S 盒**：彻底修复原版密钥扩展非单射（`V-6`）和常量平移 S 盒问题。
3. **标准 RFC 2104 HMAC**：64 字节块长，恢复 Bellare-Canetti-Krawczyk 可证明安全性。
4. **256 位 Key-Committing AEAD + AEAD-SIV**：认证标签升级至 32 字节（256 位），支持密钥承诺与抗 Nonce 重用误用（修复 `V-3`）。
5. **工程纵深防御**：全常量时间 PKCS#7 去填充（`V-1`）、CBC-HMAC 认证模式（`V-2`）、CTR 64 位计数器溢出检查（`V-4`）、输出容量边界检查（`V-5`）、错误路径自动清零缓冲区（`V-7`）与统一错误码（`V-9`）。

## 运行测试

```powershell
# JavaScript (Node.js)
node js/test_bastionx.js

# Python 3
python python/test_bastionx.py

# C++ (MSVC / g++ / clang++)
cl /EHsc /O2 /std:c++17 cpp/BastionX.cpp cpp/test_bastionx.cpp /Fe:cpp/test_bastionx.exe && cpp/test_bastionx.exe

# Go
cd go && go test ./...

# Rust
cd rust && cargo test
```

# BastionX v2.0 密码算法规范

**版本**: 2.0 (Enhanced Edition)
**基于**: Bastion 棱堡 v1.0 架构演进与全面安全加固

---

## 1. 概述与安全升级摘要

**BastionX v2.0** 是在 Bastion 1.0（256 位 SPN+ARX 分组密码）基础上构建的**加强加密跨平台密码算法库**，针对原版设计及社区安全审计（`V-1` ~ `V-9`）进行了系统性密码学加固：

| 维度 | Bastion 1.0 原版 | BastionX v2.0 加强版 |
|------|------------------|----------------------|
| 分组加密轮数 | 16 轮 | **24 轮**（+50% 安全余量） |
| 轮内扩散 | 仅奇偶独立通道 G/H_Mix + ShiftRows | **G/H_Mix + CrossMix 跨通道双向耦合 + ShiftRows**（每轮内部实现全状态扩散） |
| 轮密钥注入 | 全部轮仅 XOR | **奇偶轮交替 XOR / 模 $2^{32}$ 加法**，阻断跨轮线性/差分特征 |
| S 盒设计 | 单基础盒 + 固定异或常数平移 | **4 个代数独立 $\text{GF}(2^8)$ S 盒**（4 个不同不可约多项式 + 4 个不同可逆仿射矩阵，差分均匀度均达理论最优 4/256，0 不动点） |
| 密钥扩展 | 非双射递推，轮常数延后异或（`V-6`） | **严格双射 256 位密钥置换状态机**，每步内嵌 $\pi$ 轮常数 + 独立 S 盒 + 双重 ARX/CrossMix，100% 单射无密钥碰撞 |
| 哈希压缩函数 | 16 轮 ARX | **24 轮 ARX + CrossMix**，Davies-Meyer 前馈 + 末块封口常数 |
| HMAC 构造 | 非标准 Keyed-IV（不套用 RFC 2104 归约） | **标准 RFC 2104 HMAC**（64 字节块，满足 Bellare-Canetti-Krawczyk 可证明 PRF/MAC 安全性） |
| AEAD 标签 | 128 位（16 字节），无密钥承诺 | **256 位（32 字节）全长标签 + Key-Committing 密钥承诺** |
| Nonce 重用防护 | 无（CTR Nonce 重用灾难性泄露，`V-3`） | 新增 **AEAD-SIV 抗 Nonce 误用模式** |
| CBC 模式安全 | 存在 Padding Oracle / 未认证风险（`V-1`/`V-2`） | **全常量时间 PKCS#7 去填充 + 失败自动清零 + 统一错误码 + 新增 CBC-HMAC 认证模式** |
| CTR 溢出检查 | 未检查 64 位计数器回绕（`V-4`） | **严格检测 64 位计数器溢出并拒绝加密** |
| XTS 弱密钥与分支 | 未检查 `key1 == key2` | **常量时间拒绝 `key1 == key2` + 全无分支 `gfMul2_256`** |
| 缓冲区与内存安全 | 缺少 `outCap` 检查与失败清零（`V-5`/`V-7`/`V-9`） | **全接口显式容量检查 + 敏感材料与失败输出缓冲区强制清零 + 统一错误码** |

---

## 2. 算法参数

```text
BLOCK_SIZE         = 32 字节 (256 位, 8 × uint32 小端序)
KEY_SIZE           = 32 字节 (256 位)
NONCE_SIZE         = 24 字节 (192 位)
TAG_SIZE           = 32 字节 (256 位)
ROUNDS             = 24 轮
ROUND_KEY_WORDS    = (ROUNDS + 2) * 8 = 208 个 uint32 字
HMAC_BLOCK_SIZE    = 64 字节 (RFC 2104 标准块长)
```

### 2.1 旋转常数

```text
G_Mix:    R1=13, R2=19, R3=23, R4=29, R5=7,  R6=11, R7=5,  R8=15, R9=17
H_Mix:    R1=9,  R2=17, R3=21, R4=27, R5=3,  R6=11, R7=7,  R8=13, R9=25
CrossMix: C1=7,  C2=11, C3=19, C4=23 (XOR 偶<-奇), C5=5, C6=13, C7=17, C8=29 (ADD 奇<-偶)
```

### 2.2 四个独立 $\text{GF}(2^8)$ S 盒（用于双射密钥扩展）

对每个 $k \in \{0,1,2,3\}$，$S_k(x) = \text{Affine}_k(\text{Inv}_{P_k}(x))$（其中 $\text{Inv}(0) = 0$）：

- **S0**: 多项式 `0x12D` ($x^8+x^5+x^3+x^2+1$)，矩阵行 `[0xBA, 0xDC, 0x6E, 0x37, 0x9B, 0xCD, 0x67, 0xB1]`，常数 `0xAD`
- **S1**: 多项式 `0x11B` ($x^8+x^4+x^3+x+1$)，矩阵行 `[0xF1, 0xE3, 0xC7, 0x8F, 0x1F, 0x3E, 0x7C, 0xF8]`，常数 `0x63`
- **S2**: 多项式 `0x11D` ($x^8+x^4+x^3+x^2+1$)，矩阵行 `[0xD5, 0xAB, 0x57, 0xAE, 0x5D, 0xBA, 0x75, 0xEA]`，常数 `0x9B`
- **S3**: 多项式 `0x12B` ($x^8+x^5+x^3+x+1$)，矩阵行 `[0xE5, 0xCB, 0x97, 0x2F, 0x5E, 0xBC, 0x79, 0xF2]`，常数 `0x53`

四套 S 盒均已验证：双射（256 唯一值）、差分均匀度 = 4/256（理论下界）、0 个不动点、两两异或产生 160~170 种不同差值。

### 2.3 $\pi$ 轮常数与封口常数

`RC[0..23][0..7]` 取自圆周率 $\pi$ 小数部分前 1536 个十六进制字符（192 个 32 位大端解析字），`FINAL_CONST[0..7]` 取自紧随其后的 64 个十六进制字符（第 25 组 8 字：`0x62FB1341, 0xCEE4C6E8, 0xEF20CADA, 0x36774C01, 0xD07E9EFE, 0x2BF11FB4, 0x95DBDA4D, 0xAE909198`）。

---

## 3. 核心置换与分组密码

### 3.1 CrossMix 跨通道耦合

```text
// 正向 CrossMix（紧接 G_Mix / H_Mix 之后）
s0 ^= rotr32(s1, 7);   s2 ^= rotr32(s3, 11);  s4 ^= rotr32(s5, 19);  s6 ^= rotr32(s7, 23);
s1 += rotr32(s2, 5);   s3 += rotr32(s4, 13);  s5 += rotr32(s6, 17);  s7 += rotr32(s0, 29);

// 逆向 InvCrossMix
s7 -= rotr32(s0, 29);  s5 -= rotr32(s6, 17);  s3 -= rotr32(s4, 13);  s1 -= rotr32(s2, 5);
s6 ^= rotr32(s7, 23);  s4 ^= rotr32(s5, 19);  s2 ^= rotr32(s3, 11);  s0 ^= rotr32(s1, 7);
```

### 3.2 双射密钥扩展（Key Schedule）

```text
ks[0..7] = LE32(key[0..31])
w[0..7]  = ks[0..7]                              // 输入白化密钥

for step = 1 to 25:
    for j = 0 to 7:
        ks[j] ^= (RC[(step - 1) % 24][j] + step * 0x9E3779B9) mod 2^32
    for j = 0 to 7:
        ks[j] = sboxWordApply32(ks[j])           // S0..S3 按字节并行代换
    G_Mix(ks); CrossMix(ks); ShiftRows(ks);
    H_Mix(ks); CrossMix(ks); ShiftRows(ks);
    w[step*8 .. step*8 + 7] = ks[0..7]
```

### 3.3 24 轮分组加解密

```text
// 加密 BlockEncrypt(P, w):
s[0..7] = LE32(P) ^ w[0..7]
for r = 0 to 23:
    if r % 2 == 0: G_Mix(s) else: H_Mix(s)
    CrossMix(s)
    ShiftRows(s)
    if r % 2 == 0: s[i] ^= w[8 + r*8 + i]
    else:          s[i] = (s[i] + w[8 + r*8 + i]) mod 2^32
s[0..7] ^= w[200..207]
return LE32_bytes(s)
```

解密严格按逆序执行：解除输出白化 → 23..0 逆轮密钥（偶 XOR / 奇减）→ `InvShiftRows` → `InvCrossMix` → `InvH_Mix`/`InvG_Mix` → 解除输入白化。

---

## 4. 加密模式与密码原语

1. **CTR 模式**：24 字节 Nonce + 8 字节小端计数器（初值 0），检测 64 位计数器溢出。
2. **CBC 模式**：32 字节 IV + PKCS#7 填充；解密采用全常量时间去填充校验，失败立即清零输出缓冲区并返回统一错误。
3. **CBC-HMAC 认证模式**：从 `(key, iv)` 通过 HKDF 派生 `(encKey, macKey)`，先 CBC 加密再对 `iv || C || LE64(len(C))` 计算 32 字节 HMAC 标签（Encrypt-then-MAC）。
4. **XTS 模式**：`key1 (32B) || key2 (32B)`，常量时间拒绝 `key1 == key2`；GF($2^{256}$) 无分支乘 2（多项式 `0x0425`）；支持 ≥ 32 字节密文窃取。
5. **Hash-256**：24 轮 `G/H_Mix + CrossMix + ShiftRows + XOR RC[r]`，Davies-Meyer 前馈 `(s ^ orig) + m`，末块吸收 `FINAL_CONST` 防长度扩展。
6. **XOF**：`seed = Hash(0x01 || input)`，使用固定 24 字节域分离 Nonce `"BastionX-v2-XOF-Nonce000"` 以 CTR 加密全零缓冲区。
7. **HMAC（RFC 2104）**：64 字节块长，`Hash((K' ^ 0x5C) || Hash((K' ^ 0x36) || M))`。
8. **HKDF（RFC 5869） / PBKDF2（RFC 2898）**：基于 BastionX-HMAC；推荐口令派生迭代数 `≥ 100,000`。
9. **DeriveKey**：`baseKey = HMAC(0x00*32, "BastionX-v2-DeriveKey\0" || LE64(len(ctx)) || ctx || keyMaterial)`，经 `HKDF-Expand(baseKey, "BastionX-v2-DK-Expand", length)` 输出。
10. **AEAD（Key-Committing EtM-256）**：
    - `prk = HKDF-Extract(nonce, key)`
    - `encKey = HKDF-Expand(prk, "BastionX-v2-AEAD-Enc", 32)`
    - `macKey = HKDF-Expand(prk, "BastionX-v2-AEAD-Mac", 32)`
    - `commitKey = HKDF-Expand(prk, "BastionX-v2-AEAD-Commit", 32)`
    - `C = CTR(encKey, nonce, P)`
    - `Tag = HMAC(macKey, commitKey || nonce || AD || C || LE64(len(AD)) || LE64(len(C)))`（32 字节）
11. **AEAD-SIV（Nonce-Misuse-Resistant AEAD-256）**：
    - `prk = HKDF-Extract(nonce, key)`
    - `sivKey = HKDF-Expand(prk, "BastionX-v2-SIV-Mac", 32)`
    - `encKey = HKDF-Expand(prk, "BastionX-v2-SIV-Enc", 32)`
    - `commitKey = HKDF-Expand(prk, "BastionX-v2-SIV-Commit", 32)`
    - `Tag = HMAC(sivKey, commitKey || nonce || AD || P || LE64(len(AD)) || LE64(len(P)))`（32 字节）
    - `C = CTR(encKey, Tag[0..23], P)`，输出 `C || Tag`
    - 解密校验失败时强制清零明文缓冲区，绝不泄露未认证明文。

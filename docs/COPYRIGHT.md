# gate64 版权与许可证说明

## 当前设置

| 项目 | 内容 |
|---|---|
| 许可证 | Apache License 2.0（创建仓库时选择；`LICENSE` 保持原文，未作修改） |
| 版权声明 | `Copyright 2026 polyahub`（以 `NOTICE` 第二行为准） |
| 声明位置 | `NOTICE`、每个源文件头部、`gate64 version` 输出、管理后台页脚、`README.md` 和 `README.zh-CN.md` |
| 自动检查 | `scripts/copyright.sh check`（`make check` 和 CI 都会运行） |

默认的版权人取自仓库所有者的 GitHub 名称。如果代码实际归属某个人或某家公司，请按下文「修改版权人」改成真实的权利人名称。

## 为什么不修改 LICENSE

`LICENSE` 末尾的 “APPENDIX: How to apply the Apache License to your work” 是一段**使用说明**：它告诉你如何在**自己的文件**里声明版权，其中的 `Copyright [yyyy] [name of copyright owner]` 是模板，不需要、也不应该在 `LICENSE` 里填写。

保持 `LICENSE` 为原文的好处：GitHub 和各种许可证扫描工具能准确识别为 Apache-2.0；使用者也不必逐字比对是否被改过条款。`scripts/copyright.sh check` 会校验 `LICENSE` 没有被改动。

## 版权声明放在哪里

### 1. NOTICE 文件

```
gate64
Copyright 2026 polyahub
```

Apache-2.0 第 4(d) 条规定：如果作品带有 `NOTICE` 文件，任何再分发（包括只分发编译好的二进制）都必须保留其中的署名内容。因此把版权声明写进 `NOTICE`，就能要求下游保留你的署名。`NOTICE` 只放署名，不要写其他条款。

### 2. 源文件头部

每个源文件开头两行（按文件类型使用对应的注释符号）：

```go
// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0
```

`SPDX-License-Identifier` 是 SPDX 规范定义的机器可读许可证标识，Linux 内核等大量项目使用它代替冗长的许可证样板文字。单个文件被复制到别的项目里时，依然能看出它的来源和许可证。

覆盖的文件类型：Go、JavaScript、CSS、HTML、Shell、Python、Makefile、YAML、systemd 单元和配置文件示例。新增文件后运行：

```bash
scripts/copyright.sh fix     # 自动补全缺少的文件头
scripts/copyright.sh check   # 检查（CI 也会运行）
```

### 3. 程序本身

`internal/version/version.go` 中的 `Copyright` 常量由脚本与 `NOTICE` 保持一致，`gate64 version` 和管理后台页脚都显示它：

```
$ gate64 version
gate64 v0.1.0
Copyright 2026 polyahub
License: Apache-2.0
```

## 修改版权人

`NOTICE` 第二行是唯一的数据来源，用脚本一次性修改所有位置：

```bash
scripts/copyright.sh set "某某科技有限公司"          # 只改版权人
scripts/copyright.sh set "张三" 2026-2027           # 同时改年份
```

脚本会更新 `NOTICE`、所有源文件头部、`internal/version/version.go`、本文档和两份 README（`README.md`、`README.zh-CN.md`），最后自动检查一遍。`LICENSE` 不会被改动。

选择版权人时注意：

- 版权人应当是真正拥有著作权的主体：个人业余开发的，一般归个人（写真实姓名或常用署名）；在公司任职期间为完成工作任务开发的「职务作品」，通常归公司（写营业执照上的全称），具体以劳动合同或协议约定为准。
- 修改不影响已经发布的版本：已发布的副本仍按当时的声明和 Apache-2.0 继续使用。

## 年份怎么写

- 写**首次发布**的年份（2026），之后不必每年修改。著作权保护期与这个年份无关；Go、Kubernetes 等项目的文件头也只写创建时的年份，不逐年更新。
- 如果希望体现持续更新，可以写成区间，例如 `2026-2027`（见上面的 `set` 命令）。

## 贡献者

- Apache-2.0 第 5 条：除非贡献者另有明确声明，有意提交给项目的贡献按 Apache-2.0 授权。
- 贡献者保留自己所写部分的著作权。需要署名时，可以在文件头追加一行自己的版权行，保留项目原有的那一行（检查脚本只要求项目这一行存在）。
- 可选：要求提交时使用 `git commit -s`（DCO，Developer Certificate of Origin）声明有权提交这些代码，或者签署 CLA。目前项目没有设置这项要求。

## 第三方依赖

- gate64 只使用 Go 标准库，没有第三方依赖（`go.mod` 中没有 `require`）；管理后台的 JavaScript 和 CSS 也没有使用第三方库。
- 编译出的二进制文件包含 Go 运行时和标准库，它们采用 BSD-3-Clause 许可证。分发二进制时，建议同时附上 Go 的许可证文件（`$(go env GOROOT)/LICENSE`）。
- 以后如果引入第三方代码：先确认其许可证与 Apache-2.0 兼容（MIT、BSD、Apache-2.0 等可以）；GPL 类许可证会改变整个程序的分发条件，不要直接引入 GPL 代码（这也是 gate64 没有移植 TAYGA、Jool 等 GPL 项目代码、而是按 RFC 独立实现的原因）；如果依赖本身是 Apache-2.0 且带有 `NOTICE` 文件，需要把它的 `NOTICE` 内容并入本项目的 `NOTICE`。

## 商标

Apache-2.0 第 6 条明确不授予商标权：别人可以按许可证使用代码，但不能因此使用 “gate64” 这个名称为自己的产品背书。如果需要保护名称，可以另行申请商标注册。

## 在中国大陆的著作权

- 根据《著作权法》和《计算机软件保护条例》，软件著作权自开发完成之日起**自动产生**，不需要登记，也不以写版权声明为前提。版权声明的作用是表明权利人、方便证明权属和维权。
- 如果需要更有力的权属证明（例如商业合作、融资、申报高新技术企业或政府项目），可以向中国版权保护中心申请「计算机软件著作权登记」（俗称软著）。登记时填写的著作权人应与 `NOTICE` 中的版权人一致。
- 开源发布不会让你失去著作权：Apache-2.0 是把使用权授予他人，著作权仍然属于你。

## 检查清单

- [x] `LICENSE`：Apache-2.0 原文，未修改
- [x] `NOTICE`：`gate64` / `Copyright 2026 polyahub`
- [x] 所有源文件：版权行 + `SPDX-License-Identifier: Apache-2.0`
- [x] `gate64 version` 与管理后台页脚显示版权和许可证
- [x] `README.md`（英文）和 `README.zh-CN.md`（中文）中的许可证说明
- [x] `scripts/copyright.sh check` 自动检查（`make check`、CI）

> 以上为一般性说明，不构成法律意见；涉及商业合同或权属争议时，请咨询专业律师。

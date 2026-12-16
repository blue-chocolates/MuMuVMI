# MuMuVMI

基于宿主机 **VMI（Virtual Machine Introspection，虚拟机自省）** 的 MuMu 模拟器外置只读内存访问工具与 Cheat Engine Server（CEServer）。

无需 Root 权限，无需在 Android 模拟器内部安装、推送或注入任何组件，直接从 Windows 宿主机外部解析虚拟机内存与系统结构，为兼容 CEServer 协议的客户端提供只读访问能力。

---

## 什么是 VMI（Virtual Machine Introspection）？

**VMI（虚拟机自省 / 虚拟机内省）** 是虚拟化与系统安全研究中的标准技术概念，核心思想是：**站在虚拟机外部（宿主机层），直接观察、解析并还原虚拟机内部的运行状态（进程列表、内存映射、模块信息等），而无需在虚拟机内部部署任何代理程序（Agentless）。**

### 传统方案 vs 宿主机 VMI 方案

| 对比维度 | 传统 In-Guest 方案（模拟器内运行 `ceserver`） | MuMuVMI（宿主机侧 VMI） |
| :--- | :--- | :--- |
| **Root 权限** | 通常需要 Root 权限 | **无需 Root** |
| **Guest 端改动** | 需向 Android 内推送并运行可执行文件或注入模块 | **零侵入（Agentless）**，模拟器内无额外进程/文件 |
| **工作视角** | 从 Android 系统内部调用 `ptrace` / `/proc` | 从 Windows 宿主机直接读取 `MuMuVMMHeadless.exe` 内存 |
| **访问权限** | 读写混合，易触发内部环境限制 | **纯宿主机只读**，不修改虚拟机内存 |

### 地址翻译链路

MuMu 模拟器底层运行着基于 VirtualBox 架构的 Linux/Android 虚拟机（宿主机进程为 `MuMuVMMHeadless.exe`）。`MuMuVMI` 在 Windows 侧直接打通了从 Android 进程虚拟地址到宿主机内存的完整映射链路：

```text
Guest 虚拟地址 (GVA)
  └─▶ x86_64 四级页表遍历 (目标进程页表基址)
        └─▶ Guest 物理地址 (GPA)
              └─▶ 虚拟机物理内存块实时映射
                    └─▶ 宿主机进程虚拟地址 (HVA @ MuMuVMMHeadless.exe)
```

借助这条链路，程序在宿主机外部即可直接还原出 Android 内部的进程信息、模块列表与内存区域布局，并通过 CEServer 协议提供给外部客户端使用。

---

## 核心特性

- **宿主机纯只读访问**：宿主机侧仅申请只读进程权限，不修改目标进程与虚拟机内存。
- **兼容 CEServer 网络协议**：可对接标准版或自编译去特征版 Cheat Engine 客户端，支持枚举 Android 内部进程（含完整应用包名）、模块与内存区域及只读扫描。
- **大内存扫描优化**：采用批量四级页表遍历、多级页表缓存、稀疏内存空洞跳过及内存块动态同步机制，提升大范围读取与扫描效率。

---

## 适用环境与前置条件

- **宿主机**：Windows 64 位系统。
- **模拟器**：MuMuPlayer（已在 Android 12 / Linux `5.4.32-perf-gda349bfae95e` x86_64 环境下验证，对应宿主机进程 `MuMuVMMHeadless.exe`）。
- **客户端**：支持 CEServer 网络协议的 Cheat Engine 客户端（本机验证使用自编译去特征版 CE，亦兼容常规支持 CEServer 协议的 CE 客户端）。
- **运行权限**：如遇进程读取权限不足，需以**管理员身份**运行。

---

## 当前限制

- **仅支持只读访问**：不包含内存写入与调试器附加功能。
- **内核版本适配范围**：当前已在 Linux `5.4.32-perf-gda349bfae95e`（Android 12）环境下验证，不同内核版本的 MuMuPlayer 可能需要额外适配。
- **单实例限制**：当前默认面向单个运行中的 `MuMuVMMHeadless.exe` 实例。

---

## 免责声明

本项目仅用于 **虚拟化技术研究、VMI（虚拟机自省）原理学习、内存取证分析与合规软件调试**。请勿将本项目用于任何违反当地法律法规、侵犯他人合法权益或破坏软件/服务公平性的用途。使用本项目所产生的一切后果均由使用者自行承担。

# FN · 免费节点聚合（GitHub Actions 驱动）

每天北京时间 06:10 自动抓取公开订阅源，去重后产出三个文件：

| 文件 | 用途 |
|---|---|
| `sub.txt` | 明文节点，一行一个，方便查看/筛选 |
| `sub.base64.txt` | base64 订阅，v2rayN / v2rayNG / Shadowrocket 直接导入 |
| `meta.json` | 条数、生成时间、每个源的成功状态 |

## 订阅地址

私有仓库需要带 Token 才能读取，因此用 **raw + token 的 API 地址**。
推荐走 jsDelivr（支持私有库，需 token），或者用你自己的 WorkBuddy 转发地址。

实际使用请取 `sub.base64.txt`。

## 手动触发

Actions → `FN daily crawl` → Run workflow。

## 本地测试

```bash
GITHUB_TOKEN=你的token node fetch.js
```

## 备注

- 只依赖 Node 内置模块，无 npm 依赖，Actions 里秒起
- 单源 45 秒超时，8 路并发；抓不到就跳过，不会拖住整体
- 产出少于 50 条直接失败退出，避免用空结果覆盖线上

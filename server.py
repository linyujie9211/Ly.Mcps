"""Clear MCP 管理网关（单进程多端点 + API Key 鉴权）

每个领域一个独立 MCP 端点（对标高德多产品形态），共享同一进程/端口/配置/鉴权：
  /mcp/db     -> db     数据库：环境列表 / 表结构 / 只读 SQL
  /mcp/oss    -> oss    阿里云 OSS：签名临时下载 URL
  /mcp/crypto -> crypto 通用加解密：md5 / sha256 / base64 / AES

连接、账号密码、AccessKey 等敏感信息全部来自服务端 appsetting.json，任何工具都不回传。
所有 /mcp/* 端点需携带正确 key（URL 参数 ?key= 或请求头 X-API-Key）才能调用。
"""
import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from mcp.server.mcpserver import MCPServer
from starlette.applications import Starlette
from starlette.responses import FileResponse, JSONResponse
from starlette.routing import Route

from services import crypto_service
from services import db_service
from services import des_util
from services import oss_service

# 打包成 exe（onefile）时模块路径指向临时解压目录，配置须从 exe 所在目录读取
_BASE_DIR = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).parent
_CONFIG_PATH = _BASE_DIR / "appsetting.json"

# 三个领域的独立 MCP 实例：工具按领域归属，客户端按需接入（互不干扰上下文）
db_mcp = MCPServer("db")
oss_mcp = MCPServer("oss")
crypto_mcp = MCPServer("crypto")


def _load_config():
    """读取全量配置（含 api_key、environments、oss）"""
    with open(_CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _get_env_config(environment):
    """按名称取环境连接配置，找不到时抛错并列出可用环境名（不含敏感信息）"""
    # 每次调用即时读配置文件，改配置无需重启 MCP 服务。
    environments = _load_config().get("environments", {})
    cfg = environments.get(environment)
    if not cfg:
        raise ValueError(
            f"环境不存在: {environment}，可用环境: {json.dumps(list(environments.keys()), ensure_ascii=False)}"
        )
    return cfg


# ---------- db：数据库工具 ----------

@db_mcp.tool()
def get_environments() -> str:
    """获取可用的数据库环境名称列表（Dev/Test/UAT/正式），只返回环境名称，不含任何连接地址、账号或密码"""
    # 敏感信息（server/uid/pwd）只保存在服务端 appsetting.json，此处仅提取环境名返回。
    with open(_CONFIG_PATH, "r", encoding="utf-8") as f:
        environments = json.load(f).get("environments", {})
    return json.dumps(
        {"environments": list(environments.keys()), "count": len(environments)},
        ensure_ascii=False,
    )


@db_mcp.tool()
def get_table_schema(environment: str, tables: str = "", force_refresh: bool = False) -> str:
    """获取指定环境的数据库表结构。不传 tables 时返回全量：每张表的表名、表备注，以及全部字段明细（字段名、类型、是否可空、字段备注描述）和索引信息

    Args:
        environment: 环境名称（通过 get_environments 获取，如 Dev/Test/UAT/正式）
        tables: 可选，逗号分隔的表名关键字（子串、大小写不敏感），只返回匹配的表及其字段明细；不传返回全量
        force_refresh: 是否跳过缓存强制重查（表结构默认有 24 小时磁盘缓存）
    """
    # 大库全量 schema 太长，支持按表名关键字过滤；查询结果带 24h 磁盘缓存，
    # 缓存按 server|database 维度存储。environment 不存在时返回可用环境列表提示。
    cfg = _get_env_config(environment)
    tree = db_service.get_schema_tree(cfg, force_refresh=force_refresh)
    total = len(tree.get("tables", []))
    kw = [t.strip() for t in (tables or "").split(",") if t.strip()]
    if kw:
        low_kw = [k.lower() for k in kw]
        matched = [t for t in tree.get("tables", [])
                   if any(k in t.get("name", "").lower() for k in low_kw)]
        if not matched:
            return json.dumps({
                "database": tree.get("database", ""),
                "tables_total": total,
                "message": f"未找到表名包含 {tables} 的表，可先不带 tables 参数获取全量表名列表",
            }, ensure_ascii=False)
        tree["tables"] = matched
    return json.dumps({**tree, "tables_total": total}, ensure_ascii=False)


@db_mcp.tool()
def query_sql(environment: str, sql: str) -> str:
    """对指定环境执行只读 SELECT 查询，返回列名和数据行（未写 TOP 时默认最多返回 10 行）

    Args:
        environment: 环境名称（通过 get_environments 获取，如 Dev/Test/UAT/正式）
        sql: SQL Server 的 SELECT 查询语句（禁止 INSERT/UPDATE/DELETE 等写操作）
    """
    # 只读安全：SQL 只允许 SELECT 单语句（自动剥 markdown 代码块、禁止分号多条、
    # 拦截 INSERT/UPDATE/DELETE/DDL 等写关键字）；未写 TOP 自动补 TOP 10；
    # 连接只读打开 + READ UNCOMMITTED，不阻塞业务。
    cfg = _get_env_config(environment)
    safe_sql = db_service.sanitize_sql(sql)
    columns, rows = db_service.execute_select_sql(cfg, safe_sql)
    return json.dumps({
        "sql": safe_sql,
        "columns": columns,
        "rows": rows,
        "row_count": len(rows),
        "database": cfg["database"],
    }, ensure_ascii=False)


# ---------- oss：阿里云 OSS 工具 ----------

@oss_mcp.tool()
def oss_sign_url(object_keys: list[str], bucket_name: str, expire_hours: int = 24,
                 process: str = "") -> str:
    """批量生成阿里云 OSS 文件的带签名临时访问 URL（只读下载），AccessKey 等敏感信息不会返回。一次调用可同时签多个文件，无需逐个调用

    Args:
        object_keys: OSS 对象键字符串数组（文件完整路径，如 ["upload/2026/报告.pdf", "case/1.jpg"]，不含 bucket 名），一次可传多个
        bucket_name: 目标 OSS bucket 名称（须为服务端已登记的 bucket，如 cleartest1 / clearsitepro），不存在则直接报错
        expire_hours: 签名有效期（小时），默认 24，最大 168（7 天）
        process: 可选，图片处理参数（如 image/resize,w_200），不传则返回原始文件，对本次所有文件生效
    """
    # 入参为字符串数组：MCP schema 生成 array 类型，LLM 直接传 JSON 数组无需拼接；
    # bucket_name 决定签名所用的 bucket/AK（配置在 appsetting.json，可按环境分组）；
    # bucket 不存在直接报错（带可用 bucket 列表）；单个 key 失败不影响其他。
    if not isinstance(object_keys, list) or not any(isinstance(k, str) and k.strip() for k in object_keys):
        raise ValueError("object_keys 必须为非空的字符串数组，如 [\"a/1.jpg\", \"b/2.png\"]")
    if not (bucket_name or "").strip():
        raise ValueError("bucket_name 不能为空")
    keys = [k.strip() for k in object_keys if isinstance(k, str) and k.strip()]
    items = oss_service.sign_object_urls(keys, expire_hours=expire_hours,
                                         process=process, bucket_name=bucket_name.strip())
    ok_count = sum(1 for it in items if "url" in it)
    return json.dumps({"bucket_name": bucket_name.strip(), "count": ok_count,
                       "total": len(items), "items": items}, ensure_ascii=False)


# ---------- crypto：通用加解密工具 ----------

@crypto_mcp.tool()
def crypto_hash(text: str, algorithm: str = "md5") -> str:
    """计算文本的哈希摘要，支持 md5 和 sha256

    Args:
        text: 要计算哈希的文本（UTF-8）
        algorithm: 哈希算法，md5 或 sha256，默认 md5
    """
    # 算法白名单分发，未知算法直接报错引导。
    algo = (algorithm or "md5").lower().strip()
    if algo == "md5":
        return json.dumps({"algorithm": "md5", "hash": crypto_service.md5(text)})
    if algo == "sha256":
        return json.dumps({"algorithm": "sha256", "hash": crypto_service.sha256(text)})
    raise ValueError(f"不支持的算法: {algorithm}（仅支持 md5 / sha256）")


@crypto_mcp.tool()
def crypto_base64(text: str, mode: str = "encode") -> str:
    """Base64 编码或解码文本

    Args:
        text: 要处理的文本（解码时传 Base64 字符串）
        mode: encode 编码 / decode 解码，默认 encode
    """
    m = (mode or "encode").lower().strip()
    if m == "encode":
        return json.dumps({"mode": "encode", "result": crypto_service.base64_encode(text)})
    if m == "decode":
        return json.dumps({"mode": "decode", "result": crypto_service.base64_decode(text)})
    raise ValueError(f"不支持的模式: {mode}（仅支持 encode / decode）")


@crypto_mcp.tool()
def crypto_aes(text: str, secret: str, mode: str = "encrypt") -> str:
    """AES-256-CBC 对称加解密文本（密钥由调用方传入，服务端不存储）

    Args:
        text: 明文（加密时）或 Base64 密文（解密时）
        secret: 密钥（任意长度文本，不足自动派生到 256 位；解密必须与加密一致）
        mode: encrypt 加密 / decrypt 解密，默认 encrypt
    """
    # 密钥由调用方传参、即时使用，不写入任何配置或日志；加解密对称可逆。
    m = (mode or "encrypt").lower().strip()
    if m == "encrypt":
        return json.dumps({"mode": "encrypt", "result": crypto_service.aes_encrypt(text, secret)})
    if m == "decrypt":
        return json.dumps({"mode": "decrypt", "result": crypto_service.aes_decrypt(text, secret)})
    raise ValueError(f"不支持的模式: {mode}（仅支持 encrypt / decrypt）")


# ---------- HTTP 装配：静态页 / 配置接口 / 多 MCP 端点 / 鉴权 ----------

async def api_config(request):
    """返回调用说明所需信息：key、各 MCP 端点、环境列表（不含数据库连接敏感信息）"""
    # 供静态说明页 fetch 渲染"带 key 的真实调用示例"；内网工具，页面本身不做鉴权。
    cfg = _load_config()
    envs = list(cfg.get("environments", {}).keys())
    return JSONResponse({
        "api_key": cfg.get("api_key", ""),
        "environments": envs,
        "mcps": [
            {"name": "db", "path": "/mcp/db",
             "desc": "SQL Server 数据库：环境列表 / 表结构 / 只读查询",
             "tools": ["get_environments", "get_table_schema", "query_sql"]},
            {"name": "oss", "path": "/mcp/oss",
             "desc": "阿里云 OSS：带签名临时下载 URL",
             "tools": ["oss_sign_url"]},
            {"name": "crypto", "path": "/mcp/crypto",
             "desc": "通用加解密：md5 / sha256 / base64 / AES / DES",
             "tools": ["crypto_hash", "crypto_base64", "crypto_aes", "crypto_des"]},
        ],
    })


async def index_page(request):
    """返回静态说明页"""
    return FileResponse(_BASE_DIR / "index.html")


class ApiKeyMiddleware:
    """API Key 鉴权 ASGI 中间件"""

    def __init__(self, app, get_key):
        self.app = app
        self._get_key = get_key

    async def __call__(self, scope, receive, send):
        # 拦截所有 /mcp/* 端点；key 支持两种传法：URL 参数 ?key=xxx（客户端配置最简单）
        # 或请求头 X-API-Key: xxx（程序化调用更安全）；不匹配一律 401 拒绝。
        # 注意必须先判断 scope 类型再取 path：lifespan 等非 http 消息没有 path 键。
        if scope["type"] == "http" and (scope["path"].rstrip("/") or "/").startswith("/mcp"):
            query = dict(
                p.split("=", 1) for p in scope.get("query_string", b"").decode("utf-8").split("&") if "=" in p
            )
            headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in scope.get("headers", [])
            }
            provided = query.get("key") or headers.get("x-api-key", "")
            if not provided or provided != self._get_key():
                body = json.dumps({"error": "无效的 API Key，请在请求中携带正确的 key 参数或 X-API-Key 请求头"},
                                  ensure_ascii=False).encode("utf-8")
                await send({"type": "http.response.start", "status": 401,
                            "headers": [(b"content-type", b"application/json; charset=utf-8")]})
                await send({"type": "http.response.body", "body": body})
                return
        await self.app(scope, receive, send)


# 每个 MCP 实例生成 streamable-http 子应用（各注册在自己的完整路径上），
# 子应用只有一条 Route，直接并进主应用路由表（避免 Mount 剥前缀导致的 307 问题）。
db_app = db_mcp.streamable_http_app(streamable_http_path="/mcp/db", host="0.0.0.0")
oss_app = oss_mcp.streamable_http_app(streamable_http_path="/mcp/oss", host="0.0.0.0")
crypto_app = crypto_mcp.streamable_http_app(streamable_http_path="/mcp/crypto", host="0.0.0.0")


@asynccontextmanager
async def lifespan(app):
    # 三个 session manager 须随外层应用 lifespan 启动（子应用挂载时 SDK 不会自动触发）
    async with db_mcp.session_manager.run(), \
               oss_mcp.session_manager.run(), \
               crypto_mcp.session_manager.run():
        yield


app = Starlette(
    routes=[
        Route("/", index_page),
        Route("/api/config", api_config),
        db_app.routes[0],      # POST /mcp/db
        oss_app.routes[0],     # POST /mcp/oss
        crypto_app.routes[0],  # POST /mcp/crypto
    ],
    lifespan=lifespan,
)
app = ApiKeyMiddleware(app, lambda: _load_config().get("api_key", ""))

@crypto_mcp.tool()
def crypto_des(text: str, key: str = "", mode: str = "encrypt") -> str:
    """DES 加解密（与 C# ClearUtil.DESEncrypt 完全兼容，大写十六进制密文）。不传 key 时使用服务端配置的默认密钥

    Args:
        text: 明文（加密时）或十六进制密文（解密时）
        key: 可选，DES 密钥；不传使用服务端 appsetting.json 的 crypto.des_default_key
        mode: encrypt 加密 / decrypt 解密，默认 encrypt
    """
    # 默认密钥写死在代码里不安全也难更换，改为配置文件下发（改动即时生效）；
    # 与 Ly.Tools key-manager-skill / ClearUtil 同一套算法：MD5 派生密钥 + DES-CBC + PKCS7 + GBK。
    m = (mode or "encrypt").lower().strip()
    real_key = (key or "").strip() or _load_config().get("crypto", {}).get("des_default_key", "")
    if not real_key:
        raise ValueError("未提供密钥，且服务端未配置 crypto.des_default_key")
    if m == "encrypt":
        return json.dumps({"mode": "encrypt", "cipher_text": des_util.des_encrypt_text(text, real_key)}, ensure_ascii=False)
    if m == "decrypt":
        return json.dumps({"mode": "decrypt", "plain_text": des_util.des_decrypt_text(text, real_key)}, ensure_ascii=False)
    raise ValueError(f"不支持的模式: {mode}（仅支持 encrypt / decrypt）")


if __name__ == "__main__":
    # HTTP 模式启动：端口从 appsetting.json 的 port 字段读取（默认 8600），
    # 管理页面 http://localhost:<port>/ ，MCP 端点 /mcp/db、/mcp/oss、/mcp/crypto（均需带 key）
    port = int(_load_config().get("port", 8600))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")

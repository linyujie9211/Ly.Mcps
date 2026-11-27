"""阿里云 OSS 服务：生成签名临时访问 URL（逻辑对齐 ClearSite OssUtil.GeneratePresignedUri）

AccessKey 等敏感信息全部来自服务端 appsetting.json，任何工具都不回传。
"""
import base64
import datetime
import hashlib
import hmac
import json
import sys
from pathlib import Path
from urllib.parse import quote, urlparse

# 打包成 exe（onefile）时模块路径指向临时解压目录，配置须从 exe 所在目录读取；
# 源码运行时本文件位于 services/ 下，取上一级即项目根目录
_BASE_DIR = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent
_CONFIG_PATH = _BASE_DIR / "appsetting.json"

DEFAULT_EXPIRE_HOURS = 24  # 签名 URL 默认有效期（小时），对齐 OssUtil 的 24 小时默认值


def load_oss_config(bucket_name):
    """按 bucket_name 查找 OSS 配置（endpoint/access_key_id/access_key_secret/bucket_name）

    配置文件里 oss 节点可按环境分组（如 Test/正式），查找只认 bucket_name；
    bucket 不存在时直接报错并返回可用 bucket 列表。
    """
    import json
    with open(_CONFIG_PATH, "r", encoding="utf-8") as f:
        oss_all = json.load(f).get("oss", {})
    # 兼容旧版平铺结构（无环境分组时视为单环境）
    if "endpoint" in oss_all:
        oss_all = {"Test": oss_all}
    for env, cfg in oss_all.items():
        if cfg.get("bucket_name") == bucket_name:
            missing = [k for k in ("endpoint", "access_key_id", "access_key_secret", "bucket_name")
                       if not cfg.get(k) or str(cfg.get(k)).startswith("填写")]
            if missing:
                raise ValueError(f"OSS 配置不完整（appsetting.json 的 oss.{env} 缺少: {', '.join(missing)}）")
            return cfg
    buckets = ", ".join(c.get("bucket_name", "?") for c in oss_all.values())
    raise ValueError(f"bucket_name {bucket_name!r} 不存在，可用 bucket: {buckets}")


def sign_object_url(object_key, expire_hours=None, process="", bucket_name=""):
    """生成单个 OSS object 的带签名临时访问 URL（只读 GET），保持单条调用入口"""
    cfg = load_oss_config(bucket_name)
    return _sign_one(cfg, object_key, expire_hours, process)


def sign_object_urls(object_keys, expire_hours=None, process="", bucket_name=""):
    """批量生成签名 URL：配置只读一次、签名循环执行，单个 key 失败不影响其他

    返回与入参顺序一致的列表，失败项对应元素为 {"object_key": 原key, "error": 错误信息}。
    """
    cfg = load_oss_config(bucket_name)
    results = []
    for key in object_keys:
        try:
            results.append(_sign_one(cfg, key, expire_hours, process))
        except (ValueError, TypeError) as e:
            results.append({"object_key": str(key).strip(), "error": str(e)})
    return results


def _sign_one(cfg, object_key, expire_hours, process):
    """单 key 签名内核（cfg 由调用方传入，批量时避免重复读配置文件）

    逻辑对齐 OssUtil.GeneratePresignedUri：V1 签名（base64 hmac-sha1），
    URL 带 OSSAccessKeyId + Expires + Signature 三个查询参数，不引额外 SDK 依赖。
    """
    # expire_hours 兜底默认 24h；object_key 按路径逐段 URL 编码（兼容中文文件名）；
    # 带图片处理参数（x-oss-process）时该参数须参与签名串，否则 OSS 返回签名错误。
    hours = DEFAULT_EXPIRE_HOURS if expire_hours is None else int(expire_hours)
    if hours <= 0 or hours > 24 * 7:
        raise ValueError("expire_hours 必须在 1 ~ 168（7天）之间")

    key_path = "/".join(quote(seg, safe="") for seg in str(object_key).strip("/").split("/"))
    if not key_path:
        raise ValueError("object_key 不能为空")

    expires = int((datetime.datetime.now() + datetime.timedelta(hours=hours)).timestamp())
    resource = f"/{cfg['bucket_name']}/{key_path}"
    process_q = f"?x-oss-process={quote(process, safe='/')}" if process else ""

    # V1 签名：StringToSign = VERB\nContentMd5\nContentType\nExpires\nBucket/Object(子资源)
    sub_resource = f"x-oss-process={quote(process, safe='/')}" if process else ""
    string_to_sign = f"GET\n\n\n{expires}\n{resource}" + (f"?{sub_resource}" if sub_resource else "")
    signature = base64.b64encode(hmac.new(
        cfg["access_key_secret"].encode("utf-8"),
        string_to_sign.encode("utf-8"),
        hashlib.sha1).digest()).decode()

    endpoint = cfg["endpoint"].rstrip("/")
    host = urlparse(endpoint).netloc or endpoint
    scheme = urlparse(endpoint).scheme or "https"
    url = f"{scheme}://{cfg['bucket_name']}.{host}/{key_path}{process_q}"
    sep = "&" if "?" in url else "?"
    url += (f"{sep}OSSAccessKeyId={quote(cfg['access_key_id'], safe='')}"
            f"&Expires={expires}&Signature={quote(signature, safe='')}")
    return {"url": url, "expires_at": expires, "expire_hours": hours,
            "object_key": key_path, "bucket": cfg["bucket_name"]}

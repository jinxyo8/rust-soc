-- Example Lua transform: raise the severity of events by admin accounts and
-- drop health-check noise. Use it after any parser:
-- 示例 Lua 转换：提高管理员账号事件的严重级别，并丢弃健康检查噪声。可用在任何解析器之后：
--
--   [[parsers]]
--   name = "cloudtrail_tagged"
--   base = "cloudtrail"
--   transforms = ["tag_admins"]
--
-- transform(event) gets the event as a table and returns it, or nil to drop
-- it. Platform fields (uid, source_name, source_type, ...) cannot change.
-- transform(event) 接收事件表并返回它，返回 nil 则丢弃。平台字段（uid、
-- source_name、source_type 等）不能修改。

local admins = { root = true, admin = true, administrator = true }

function transform(e)
  local user = e.actor_user_name
  if user == "healthcheck" then
    return nil
  end
  if user ~= nil and admins[string.lower(user)] then
    e.severity_id = math.max(e.severity_id or 0, 4)  -- High
    e.unmapped = e.unmapped or {}
    e.unmapped.admin_account = true
  end
  return e
end

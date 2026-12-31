#include <amxmodx>
#include <amxmisc>

#define PLUGIN_NAME    "Arena16 Guard"
#define PLUGIN_VERSION "0.1.0"
#define PLUGIN_AUTHOR  "arena16"

new g_pRequireToken;
new g_pVerifyUrl;

public plugin_init()
{
    register_plugin(PLUGIN_NAME, PLUGIN_VERSION, PLUGIN_AUTHOR);

    g_pRequireToken = register_cvar("arena16_require_token", "1");
    g_pVerifyUrl    = register_cvar("arena16_verify_url", "http://127.0.0.1:4317/api/v1/server/verify-token");

    register_concmd("arena16_kick_invalid", "cmd_kick_invalid", ADMIN_RCON, "<userid> <reason>");
}

public client_authorized(id)
{
    if (!get_pcvar_num(g_pRequireToken))
        return;

    new token[512];
    get_user_info(id, "_match_token", token, charsmax(token));

    if (!token[0] || !equal(token, "a16.", 4))
    {
        new uid = get_user_userid(id);
        server_cmd("kick #%d \"Missing or invalid _match_token\"", uid);
        return;
    }

    // TODO: отправлять token + steamid + ip на backend verify-token (через curl/socket/http модуль)
    // и кэшировать jti до конца матча, чтобы не пускать повторный вход по тому же токену.
}

public client_disconnected(id)
{
    new authid[32], name[32];
    get_user_authid(id, authid, charsmax(authid));
    get_user_name(id, name, charsmax(name));

    // TODO: если матч в статусе live и игрок не завершил его штатно — слать событие MATCH_LEAVE в backend.
    log_amx("[arena16] disconnected: %s (%s)", name, authid);
}

public cmd_kick_invalid(id, level, cid)
{
    if (!cmd_access(id, level, cid, 3))
        return PLUGIN_HANDLED;

    new arg_uid[16], reason[128];
    read_argv(1, arg_uid, charsmax(arg_uid));
    read_argv(2, reason, charsmax(reason));

    new uid = str_to_num(arg_uid);
    server_cmd("kick #%d \"%s\"", uid, reason);
    return PLUGIN_HANDLED;
}

/*
 * Copyright (C) 2020-2024 Phus Lu
 * Copyright (C) Hanada
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_stream.h>
#include <ngx_stream_ssl_module.h>
#include <ngx_ssl_fingerprint.h>


typedef struct {
    ngx_flag_t  enabled;
} ngx_stream_ssl_fingerprint_main_conf_t;


static ngx_int_t ngx_stream_ssl_fingerprint_add_variables(ngx_conf_t *cf);
static ngx_int_t ngx_stream_ssl_fingerprint_postconfiguration(ngx_conf_t *cf);
static void *ngx_stream_ssl_fingerprint_create_main_conf(ngx_conf_t *cf);
static ngx_int_t ngx_stream_ssl_fingerprint_variable(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, uintptr_t data);


static ngx_command_t  ngx_stream_ssl_fingerprint_commands[] = {

    { ngx_string("ssl_fingerprint"),
      NGX_STREAM_MAIN_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_STREAM_MAIN_CONF_OFFSET,
      offsetof(ngx_stream_ssl_fingerprint_main_conf_t, enabled),
      NULL },

      ngx_null_command
};


static ngx_stream_module_t  ngx_stream_ssl_fingerprint_module_ctx = {
    ngx_stream_ssl_fingerprint_add_variables,      /* preconfiguration */
    ngx_stream_ssl_fingerprint_postconfiguration,  /* postconfiguration */

    ngx_stream_ssl_fingerprint_create_main_conf,   /* create main conf */
    NULL,                                          /* init main conf */

    NULL,                                          /* create srv conf */
    NULL                                           /* merge srv conf */
};


ngx_module_t  ngx_stream_ssl_fingerprint_module = {
    NGX_MODULE_V1,
    &ngx_stream_ssl_fingerprint_module_ctx,        /* module context */
    ngx_stream_ssl_fingerprint_commands,           /* module directives */
    NGX_STREAM_MODULE,                             /* module type */
    NULL,                                          /* init master */
    NULL,                                          /* init module */
    NULL,                                          /* init process */
    NULL,                                          /* init thread */
    NULL,                                          /* exit thread */
    ngx_ssl_fingerprint_exit_process,              /* exit process */
    NULL,                                          /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_stream_variable_t  ngx_stream_ssl_fingerprint_vars[] = {

    { ngx_string("ssl_greased"), NULL,
      ngx_stream_ssl_fingerprint_variable,
      NGX_SSL_FP_GREASED, NGX_STREAM_VAR_NOCACHEABLE, 0 },

    { ngx_string("ssl_fingerprint_ja3"), NULL,
      ngx_stream_ssl_fingerprint_variable,
      NGX_SSL_FP_JA3, NGX_STREAM_VAR_NOCACHEABLE, 0 },

    { ngx_string("ssl_fingerprint_ja3_hash"), NULL,
      ngx_stream_ssl_fingerprint_variable,
      NGX_SSL_FP_JA3_HASH, NGX_STREAM_VAR_NOCACHEABLE, 0 },

    { ngx_string("ssl_fingerprint_ja4_r"), NULL,
      ngx_stream_ssl_fingerprint_variable,
      NGX_SSL_FP_JA4_R, NGX_STREAM_VAR_NOCACHEABLE, 0 },

    { ngx_string("ssl_fingerprint_ja4"), NULL,
      ngx_stream_ssl_fingerprint_variable,
      NGX_SSL_FP_JA4, NGX_STREAM_VAR_NOCACHEABLE, 0 },

    { ngx_string("ssl_fingerprint_ja4_ro"), NULL,
      ngx_stream_ssl_fingerprint_variable,
      NGX_SSL_FP_JA4_RO, NGX_STREAM_VAR_NOCACHEABLE, 0 },

    { ngx_string("ssl_fingerprint_ja4_o"), NULL,
      ngx_stream_ssl_fingerprint_variable,
      NGX_SSL_FP_JA4_O, NGX_STREAM_VAR_NOCACHEABLE, 0 },

      ngx_stream_null_variable
};


static ngx_int_t
ngx_stream_ssl_fingerprint_variable(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, uintptr_t data)
{
    ngx_str_t  value;

    if (ngx_ssl_fingerprint_variable(s->connection, data, &value) != NGX_OK) {
        v->not_found = 1;
        v->valid = 0;
        v->no_cacheable = 1;

        return NGX_OK;
    }

    v->data = value.data;
    v->len = value.len;
    v->not_found = 0;
    v->valid = 1;
    v->no_cacheable = 0;

    return NGX_OK;
}


static void *
ngx_stream_ssl_fingerprint_create_main_conf(ngx_conf_t *cf)
{
    ngx_stream_ssl_fingerprint_main_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool,
                       sizeof(ngx_stream_ssl_fingerprint_main_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->enabled = NGX_CONF_UNSET;

    return conf;
}


static ngx_int_t
ngx_stream_ssl_fingerprint_postconfiguration(ngx_conf_t *cf)
{
    ngx_uint_t                               s;
    ngx_stream_ssl_srv_conf_t               *sscf;
    ngx_stream_core_srv_conf_t             **cscfp;
    ngx_stream_core_main_conf_t             *cmcf;
    ngx_stream_ssl_fingerprint_main_conf_t  *smcf;

    smcf = ngx_stream_conf_get_module_main_conf(
               cf, ngx_stream_ssl_fingerprint_module);
    if (smcf == NULL || smcf->enabled != 1) {
        return NGX_OK;
    }

    ngx_ssl_fingerprint_handler = ngx_ssl_fingerprint_message;

    cmcf = ngx_stream_conf_get_module_main_conf(cf, ngx_stream_core_module);
    cscfp = cmcf->servers.elts;

    for (s = 0; s < cmcf->servers.nelts; s++) {
        sscf = cscfp[s]->ctx->srv_conf[ngx_stream_ssl_module.ctx_index];
        if (sscf != NULL) {
            sscf->ssl.fp_enable = 1;
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_stream_ssl_fingerprint_add_variables(ngx_conf_t *cf)
{
    ngx_stream_variable_t  *var, *v;

    for (v = ngx_stream_ssl_fingerprint_vars; v->name.len; v++) {
        var = ngx_stream_add_variable(cf, &v->name, v->flags);
        if (var == NULL) {
            return NGX_ERROR;
        }

        var->get_handler = v->get_handler;
        var->data = v->data;
    }

    return NGX_OK;
}

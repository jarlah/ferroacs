/*
 * Minimal OB-USP-Agent vendor plugin for scripts/interop.sh:
 * registers Device.DeviceInfo.FirmwareImage.{i}. (slots 1=Active, 2=Available) and
 * FirmwareImage.{i}.Download() so ferroacs's TR-369 firmware rollout flow (ADR-0007, SD-30)
 * can be tested end-to-end against BBF OB-USP-Agent.
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "usp_api.h"
#include "usp_err_codes.h"
#include "vendor_api.h"

static const char *state_path(void) {
    const char *p = getenv("OBUSPA_FW_STATE");
    return (p && *p) ? p : "/tmp/obuspa-fw-version.txt";
}

static void read_version(char *buf, int len) {
    FILE *f = fopen(state_path(), "r");
    if (!f) {
        snprintf(buf, (size_t)len, "1.0.0");
        return;
    }
    if (!fgets(buf, len, f)) {
        snprintf(buf, (size_t)len, "1.0.0");
    } else {
        size_t n = strlen(buf);
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
            buf[--n] = '\0';
        }
    }
    fclose(f);
}

static int get_active_sw(char *buf, int len) {
    read_version(buf, len);
    return USP_ERR_OK;
}

static int on_reboot(void) {
    /* Exit cleanly so the interop runner restarts obuspa with the persisted DB. */
    _exit(0);
}

static int get_fw_status(dm_req_t *req, char *buf, int len) {
    snprintf(buf, (size_t)len, "%s", (inst1 == 1) ? "Active" : "Available");
    return USP_ERR_OK;
}

static int get_fw_version(dm_req_t *req, char *buf, int len) {
    if (inst1 == 1) {
        read_version(buf, len);
    } else if (len > 0) {
        buf[0] = '\0';
    }
    return USP_ERR_OK;
}

static int get_fw_available(dm_req_t *req, char *buf, int len) {
    (void)req;
    snprintf(buf, (size_t)len, "true");
    return USP_ERR_OK;
}

typedef struct {
    int instance;
    char url[512];
    int auto_activate;
} dl_args_t;

static void *download_thread(void *arg) {
    dl_args_t *dl = (dl_args_t *)arg;
    char cmd[1024];
    char line[256] = {0};

    snprintf(cmd, sizeof(cmd), "curl -fsS '%s'", dl->url);
    FILE *p = popen(cmd, "r");
    int ok = 0;
    if (p) {
        if (fgets(line, sizeof(line), p)) {
            const char *prefix = "FERROACS-USP-FW:";
            if (strncmp(line, prefix, strlen(prefix)) == 0) {
                char *ver = line + strlen(prefix);
                size_t n = strlen(ver);
                while (n > 0 && (ver[n - 1] == '\n' || ver[n - 1] == '\r')) {
                    ver[--n] = '\0';
                }
                FILE *f = fopen(state_path(), "w");
                if (f) {
                    fprintf(f, "%s\n", ver);
                    fclose(f);
                    ok = 1;
                }
            }
        }
        if (pclose(p) != 0) {
            ok = 0;
        }
    }

    if (ok) {
        USP_SIGNAL_OperationComplete(dl->instance, USP_ERR_OK, NULL, NULL);
        if (dl->auto_activate) {
            /* Deliver OperationComplete before rebooting (exercises SD-30). */
            sleep(1);
            USP_SIGNAL_Reboot(INVALID, "", "RemoteReboot", "Firmware upgrade");
        }
    } else {
        USP_SIGNAL_OperationComplete(dl->instance, USP_ERR_COMMAND_FAILURE, "download failed", NULL);
    }

    free(dl);
    return NULL;
}

static int start_download(dm_req_t *req, kv_vector_t *input_args, int instance) {
    (void)req;
    char *url = USP_ARG_Get(input_args, "URL", "");
    if (!url || !*url) {
        USP_ERR_SetMessage("Download() missing URL");
        return USP_ERR_INVALID_ARGUMENTS;
    }
    dl_args_t *dl = (dl_args_t *)calloc(1, sizeof(*dl));
    if (!dl) {
        return USP_ERR_INTERNAL_ERROR;
    }
    dl->instance = instance;
    snprintf(dl->url, sizeof(dl->url), "%s", url);
    bool auto_act = true;
    (void)USP_ARG_GetBool(input_args, "AutoActivate", true, &auto_act);
    dl->auto_activate = auto_act ? 1 : 0;

    pthread_t tid;
    if (pthread_create(&tid, NULL, download_thread, dl) != 0) {
        free(dl);
        return USP_ERR_INTERNAL_ERROR;
    }
    pthread_detach(tid);
    return USP_ERR_OK;
}

static char *download_in_args[] = {
    "URL",
    "AutoActivate",
    "Username",
    "Password",
    "FileSize",
    "CheckSumAlgorithm",
    "CheckSum",
};

int VENDOR_Init(void) {
    int err = USP_ERR_OK;

    vendor_hook_cb_t cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.get_active_software_version_cb = get_active_sw;
    cbs.reboot_cb = on_reboot;
    err |= USP_REGISTER_CoreVendorHooks(&cbs);

    err |= USP_REGISTER_Object("Device.DeviceInfo.FirmwareImage.{i}",
                               USP_HOOK_DenyAddInstance, NULL, NULL,
                               USP_HOOK_DenyDeleteInstance, NULL, NULL);
    err |= USP_REGISTER_Param_NumEntries("Device.DeviceInfo.FirmwareImageNumberOfEntries",
                                         "Device.DeviceInfo.FirmwareImage.{i}");
    err |= USP_REGISTER_VendorParam_ReadOnly("Device.DeviceInfo.FirmwareImage.{i}.Status",
                                             get_fw_status, DM_STRING);
    err |= USP_REGISTER_VendorParam_ReadOnly("Device.DeviceInfo.FirmwareImage.{i}.Version",
                                             get_fw_version, DM_STRING);
    err |= USP_REGISTER_VendorParam_ReadOnly("Device.DeviceInfo.FirmwareImage.{i}.Available",
                                             get_fw_available, DM_BOOL);
    err |= USP_REGISTER_AsyncOperation("Device.DeviceInfo.FirmwareImage.{i}.Download()",
                                       start_download, NULL);
    err |= USP_REGISTER_OperationArguments("Device.DeviceInfo.FirmwareImage.{i}.Download()",
                                           download_in_args,
                                           (int)(sizeof(download_in_args) / sizeof(download_in_args[0])),
                                           NULL, 0);
    return err;
}

int VENDOR_Start(void) {
    int err = USP_ERR_OK;
    err |= USP_DM_InformInstance("Device.DeviceInfo.FirmwareImage.1");
    err |= USP_DM_InformInstance("Device.DeviceInfo.FirmwareImage.2");
    return err;
}

int VENDOR_Stop(void) {
    return USP_ERR_OK;
}

#ifndef APP_UI_H
#define APP_UI_H

#include "appstate.h"

#ifdef __cplusplus
extern "C" {
#endif

void app_ui_setup_style(void);
void app_ui_render(app_state_t *state);

#ifdef __cplusplus
}
#endif

#endif

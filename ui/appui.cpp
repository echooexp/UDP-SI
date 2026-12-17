#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include "appui.h"
#include "../protocol/collidertables.h"
#include "../protocol/configgenerator.h"
#include "imgui/imgui.h"
#include <stdio.h>
#include <string.h>

void app_ui_setup_style(void) {
    ImGuiStyle &style = ImGui::GetStyle();
    ImVec4 *colors = style.Colors;

    style.WindowRounding = 6.0f;
    style.ChildRounding = 5.0f;
    style.FrameRounding = 4.0f;
    style.PopupRounding = 5.0f;
    style.ScrollbarRounding = 4.0f;
    style.GrabRounding = 4.0f;
    style.TabRounding = 4.0f;

    style.WindowPadding = ImVec2(12.0f, 12.0f);
    style.FramePadding = ImVec2(8.0f, 6.0f);
    style.ItemSpacing = ImVec2(8.0f, 6.0f);
    style.ItemInnerSpacing = ImVec2(6.0f, 4.0f);

    colors[ImGuiCol_Text]                  = ImVec4(0.92f, 0.94f, 0.96f, 1.00f);
    colors[ImGuiCol_TextDisabled]          = ImVec4(0.50f, 0.55f, 0.60f, 1.00f);
    colors[ImGuiCol_WindowBg]              = ImVec4(0.08f, 0.09f, 0.11f, 0.98f);
    colors[ImGuiCol_ChildBg]               = ImVec4(0.11f, 0.12f, 0.15f, 1.00f);
    colors[ImGuiCol_PopupBg]               = ImVec4(0.08f, 0.09f, 0.11f, 0.95f);
    colors[ImGuiCol_Border]                = ImVec4(0.20f, 0.23f, 0.28f, 0.60f);
    colors[ImGuiCol_BorderShadow]          = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);
    colors[ImGuiCol_FrameBg]               = ImVec4(0.14f, 0.16f, 0.20f, 1.00f);
    colors[ImGuiCol_FrameBgHovered]        = ImVec4(0.20f, 0.24f, 0.30f, 1.00f);
    colors[ImGuiCol_FrameBgActive]         = ImVec4(0.25f, 0.30f, 0.38f, 1.00f);
    colors[ImGuiCol_TitleBg]               = ImVec4(0.07f, 0.08f, 0.10f, 1.00f);
    colors[ImGuiCol_TitleBgActive]         = ImVec4(0.00f, 0.40f, 0.65f, 1.00f);
    colors[ImGuiCol_TitleBgCollapsed]      = ImVec4(0.05f, 0.05f, 0.06f, 0.75f);
    colors[ImGuiCol_MenuBarBg]             = ImVec4(0.10f, 0.11f, 0.13f, 1.00f);
    colors[ImGuiCol_ScrollbarBg]           = ImVec4(0.08f, 0.09f, 0.11f, 0.60f);
    colors[ImGuiCol_ScrollbarGrab]         = ImVec4(0.24f, 0.28f, 0.34f, 1.00f);
    colors[ImGuiCol_ScrollbarGrabHovered]  = ImVec4(0.30f, 0.36f, 0.44f, 1.00f);
    colors[ImGuiCol_ScrollbarGrabActive]   = ImVec4(0.00f, 0.55f, 0.85f, 1.00f);
    colors[ImGuiCol_CheckMark]             = ImVec4(0.00f, 0.80f, 0.60f, 1.00f);
    colors[ImGuiCol_SliderGrab]            = ImVec4(0.00f, 0.65f, 0.95f, 1.00f);
    colors[ImGuiCol_SliderGrabActive]      = ImVec4(0.00f, 0.80f, 1.00f, 1.00f);
    colors[ImGuiCol_Button]                = ImVec4(0.14f, 0.20f, 0.28f, 1.00f);
    colors[ImGuiCol_ButtonHovered]         = ImVec4(0.20f, 0.32f, 0.46f, 1.00f);
    colors[ImGuiCol_ButtonActive]          = ImVec4(0.00f, 0.50f, 0.80f, 1.00f);
    colors[ImGuiCol_Header]                = ImVec4(0.16f, 0.22f, 0.30f, 1.00f);
    colors[ImGuiCol_HeaderHovered]         = ImVec4(0.22f, 0.32f, 0.44f, 1.00f);
    colors[ImGuiCol_HeaderActive]          = ImVec4(0.00f, 0.45f, 0.75f, 1.00f);
    colors[ImGuiCol_Separator]             = ImVec4(0.20f, 0.23f, 0.28f, 0.80f);
    colors[ImGuiCol_SeparatorHovered]      = ImVec4(0.00f, 0.60f, 0.90f, 0.78f);
    colors[ImGuiCol_SeparatorActive]       = ImVec4(0.00f, 0.75f, 1.00f, 1.00f);
}

void app_ui_render(app_state_t *state) {
    if (!state) return;

    ImGuiIO &io = ImGui::GetIO();
    ImGui::SetNextWindowPos(ImVec2(0, 0), ImGuiCond_Always);
    ImGui::SetNextWindowSize(io.DisplaySize, ImGuiCond_Always);

    ImGuiWindowFlags flags = ImGuiWindowFlags_NoTitleBar |
                            ImGuiWindowFlags_NoResize |
                            ImGuiWindowFlags_NoMove |
                            ImGuiWindowFlags_NoCollapse |
                            ImGuiWindowFlags_NoBringToFrontOnFocus;

    ImGui::Begin("UDP-SI", nullptr, flags);

    ImGui::TextColored(ImVec4(0.00f, 0.75f, 1.00f, 1.00f), "UDP-SI");
    ImGui::SameLine();
    if (state->wd_status.has_error) {
        ImGui::TextColored(ImVec4(1.00f, 0.35f, 0.35f, 1.00f), "[Error]");
    } else if (state->session.has_valid_key) {
        ImGui::TextColored(ImVec4(0.25f, 0.90f, 0.50f, 1.00f), "[Key Ready]");
    } else {
        ImGui::TextColored(ImVec4(0.70f, 0.75f, 0.80f, 1.00f), "[Waiting Key]");
    }
    ImGui::Separator();
    ImGui::Spacing();

    bool is_on = state->enabled;
    if (is_on) {
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.12f, 0.55f, 0.32f, 1.00f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.16f, 0.68f, 0.40f, 1.00f));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.10f, 0.45f, 0.25f, 1.00f));
        if (ImGui::Button("Turn OFF  (Active)", ImVec2(-1.0f, 30.0f))) {
            state->enabled = false;
            if (state->shm) state->shm->enabled = 0;
        }
        ImGui::PopStyleColor(3);
    } else {
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.55f, 0.18f, 0.18f, 1.00f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.68f, 0.24f, 0.24f, 1.00f));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.45f, 0.14f, 0.14f, 1.00f));
        if (ImGui::Button("Turn ON   (Disabled)", ImVec2(-1.0f, 30.0f))) {
            state->enabled = true;
            if (state->shm) state->shm->enabled = 1;
        }
        ImGui::PopStyleColor(3);
    }

    ImGui::Spacing();

    ImGui::PushItemWidth(-120.0f);
    int val = state->spread_pct;
    if (ImGui::SliderInt("Targeting Spread", &val, 70, 96, "%d%%")) {
        state->spread_pct = val;
        if (val >= 90) {
            state->target_region = 0;
        } else if (val >= 80) {
            state->target_region = 1;
        } else {
            state->target_region = 2;
        }
        if (state->shm) {
            state->shm->target_spread_pct = (uint32_t)val;
            state->shm->target_region = state->target_region;
        }
    }
    ImGui::PopItemWidth();

    if (state->wd_status.has_error) {
        ImGui::TextColored(ImVec4(1.00f, 0.40f, 0.40f, 1.00f), "%s", state->wd_status.error_msg);
    } else {
        ImGui::TextDisabled("Packets: %llu recv | %llu mod | %d guns",
                            (unsigned long long)state->wd_status.pkt_recv,
                            (unsigned long long)state->wd_status.pkt_modified,
                            config_generator_injectable_count());
    }

    ImGui::End();
}

#pragma once
#include <memory>
#include <string>

#include "ui/list_view.h"
#include "ui/ui.h"
#include "views/process_model.h"

namespace wh::views {

// Navigation node: process list with lazily loaded path, command line, token and signature.
class ProcessView final : public ui::View {
public:
    ProcessView() = default;
    ~ProcessView() override {
        // Pending signature results must not reach a destroyed page.
        if (verToken_) {
            verToken_->Cancel();
        }
        Destroy();
    }
    ProcessView(const ProcessView&) = delete;
    ProcessView& operator=(const ProcessView&) = delete;

    void Refresh() override;
    void SetFilter(const std::wstring& text) override {
        list_.SetFilterText(text);
        list_.Refilter();
    }
    bool HandleCommand(int id) override { return list_.HandleCommand(id); }
    void Navigate(const std::wstring& argument) override;
    std::wstring ExportText() override { return list_.ExportVisibleTsv(); }
    void OnDpiChanged() override { list_.ApplyColumnWidths(); }

    ui::ListView& list() noexcept { return list_; }
    const std::shared_ptr<ProcModel>& model() const noexcept { return model_; }

protected:
    void OnCreated() override;
    void OnLayout(int width, int height) override;

private:
    void ApplySnapshot(const std::vector<sys::ProcessSnapshot>& snapshot, const std::vector<ULONG_PTR>& selectedPids);
    void ApplyEnrichment(const std::vector<sys::ProcessBasic>& basics);
    void RequestVerifications();
    void OnVerificationBatch();
    void OnSelection(const std::vector<size_t>& rows);

    ui::ListView list_;
    std::shared_ptr<ProcModel> model_;
    ULONG_PTR pendingPid_ = 0;  // selected once the next snapshot is in
    CancellationToken::Ptr verToken_;
};

}  // namespace wh::views

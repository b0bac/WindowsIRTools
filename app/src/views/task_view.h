#pragma once
#include <memory>
#include <string>

#include "sys/file_ver.h"
#include "sys/tasks.h"
#include "ui/list_model.h"
#include "views/list_page.h"

namespace wh::views {

struct TaskItem {
    sys::TaskEntry entry;
    std::shared_ptr<const sys::FileInfo> file;         // signature of imagePath
    std::shared_ptr<const sys::FileInfo> payloadFile;  // signature of a script a COM handler runs
    bool fileMissing = false;
    bool payloadMissing = false;
};

struct TaskTraits {
    using Model = ui::TListModel<TaskItem, TaskTraits>;
    static std::wstring Text(const TaskItem& item, int column, const Model& model);
    static ui::Risk RiskOf(const TaskItem& item);
    static std::wstring Details(const TaskItem& item, const Model& model);
    static bool LessThan(size_t rowIndexA, size_t rowIndexB, int column, const Model& model);
    static std::wstring Key(const TaskItem& item);
    static std::wstring Path(const TaskItem& item);
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};

class TaskView final : public ListPage<TaskView, TaskItem, TaskTraits> {
public:
    static void Load(std::vector<TaskItem>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    bool OnActivate(TaskItem& item, Model& model) override;
    void OnItemsSet() override;
};

// The reasons behind the risk level ("[风险] ..."), empty when the item is not flagged.
std::wstring TaskRiskText(const TaskItem& item);
void TaskSelfTest(std::wstring& report);

}  // namespace wh::views

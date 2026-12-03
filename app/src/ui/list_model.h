#pragma once
#include <string>
#include <type_traits>
#include <vector>

#include "base/string_util.h"
#include "ui/context_menu.h"
#include "ui/ui.h"

namespace wh::ui {

struct Column {
    std::wstring title;
    int width = 100;  // in 96-dpi pixels
    int format = LVCFMT_LEFT;

    Column(std::wstring columnTitle, int columnWidth, int columnFormat = LVCFMT_LEFT)
        : title(std::move(columnTitle)), width(columnWidth), format(columnFormat) {}
};

// Data source of a virtual list view. CellText and SearchText are called for visible rows
// while painting, so implementations must cache their strings (see TListModel).
class ListModel {
public:
    virtual ~ListModel() = default;

    virtual size_t RowCount() const = 0;
    virtual const std::wstring& CellText(size_t row, int column) const = 0;
    virtual Risk RowRisk(size_t row) const = 0;
    virtual const std::wstring& SearchText(size_t row) const = 0;   // filter haystack
    virtual std::wstring Details(size_t row) const = 0;              // multi-line text for the details pane
    virtual void SetColumnCount(size_t count) { (void)count; }

    // Default: every lower-cased token must occur in SearchText.
    virtual bool Accepts(size_t row, const std::vector<std::wstring>& lowerCaseTokens) const;
    // Default: natural, case-insensitive comparison of the cell text.
    virtual bool LessThan(size_t a, size_t b, int column) const;

    virtual void FillContextMenu(HMENU menu, const std::vector<size_t>& rows) const { (void)menu; (void)rows; }
    virtual bool InvokeCommand(int command, const std::vector<size_t>& rows) {
        (void)command;
        (void)rows;
        return false;
    }
    virtual bool Activate(size_t row) {
        (void)row;
        return false;
    }

    // State of the context menu last built for this model (see ContextMenu). Traits fill it
    // in FillContextMenu; the list view routes the common command ids to HandleCommonCommand.
    ContextMenu& Menu() const noexcept { return menu_; }
    bool HandleCommonCommand(int command, HWND owner) const { return menu_.Handle(command, owner); }

private:
    mutable ContextMenu menu_;
};

namespace detail {
// Detects the optional Traits hooks of TListModel.
template <typename Traits, typename Model, typename = void>
struct HasFillContextMenu : std::false_type {};
template <typename Traits, typename Model>
struct HasFillContextMenu<Traits, Model, std::void_t<decltype(Traits::FillContextMenu(
    std::declval<HMENU>(), std::declval<const Model&>(), std::declval<const std::vector<size_t>&>()))>> : std::true_type {};

template <typename Traits, typename Model, typename = void>
struct HasInvokeCommand : std::false_type {};
template <typename Traits, typename Model>
struct HasInvokeCommand<Traits, Model, std::void_t<decltype(Traits::InvokeCommand(
    std::declval<int>(), std::declval<Model&>(), std::declval<const std::vector<size_t>&>()))>> : std::true_type {};

template <typename Traits, typename Model, typename = void>
struct HasLessThan : std::false_type {};
template <typename Traits, typename Model>
struct HasLessThan<Traits, Model,
                   std::void_t<decltype(Traits::LessThan(std::declval<size_t>(), std::declval<size_t>(), std::declval<int>(),
                                                        std::declval<const Model&>()))>> : std::true_type {};

template <typename Traits, typename Item, typename = void>
struct HasKey : std::false_type {};
template <typename Traits, typename Item>
struct HasKey<Traits, Item, std::void_t<decltype(Traits::Key(std::declval<const Item&>()))>> : std::true_type {};
}  // namespace detail

// Natural comparison of two cached cells; the fallback for Traits without LessThan.
inline bool NaturalCellLess(const ListModel& model, size_t a, size_t b, int column) {
    return NaturalCompare(model.CellText(a, column), model.CellText(b, column)) < 0;
}

// ListModel over a vector of items with per-row text caches. Traits provides:
//   static std::wstring Text(const T&, int column, const Model&);
//   static Risk        RiskOf(const T&);
//   static std::wstring Details(const T&, const Model&);
// optional:
//   static bool        LessThan(size_t rowIndexA, size_t rowIndexB, int column, const Model&);
//   static std::wstring Key(const T&);          // identifies an item across refreshes
//   static void FillContextMenu(HMENU, const Model&, const std::vector<size_t>&);
//   static bool InvokeCommand(int command, Model&, const std::vector<size_t>&);
template <typename T, typename Traits>
class TListModel : public ListModel {
public:
    explicit TListModel(std::vector<T> items) : items_(std::move(items)) { cache_.resize(items_.size()); }

    size_t RowCount() const override { return items_.size(); }
    const std::vector<T>& Items() const noexcept { return items_; }
    const T& Item(size_t row) const noexcept { return items_[row]; }
    // Mutable access for data filled in later; drops the row's cached texts and risk.
    T& MutableItem(size_t row) noexcept {
        cache_[row] = Cache{};
        return items_[row];
    }
    // Drops every cached text (after a global change such as a unit setting).
    void InvalidateAll() const { cache_.assign(items_.size(), Cache{}); }
    void SetColumnCount(size_t count) override { columns_ = count; }

    const std::wstring& CellText(size_t row, int column) const override {
        Cache& cache = cache_[row];
        if (cache.cells.size() <= static_cast<size_t>(column)) {
            cache.cells.resize(static_cast<size_t>(column) + 1);
            cache.done.resize(cache.cells.size());
        }
        const size_t index = static_cast<size_t>(column);
        if (!cache.done[index]) {
            cache.cells[index] = Traits::Text(items_[row], column, *this);
            cache.done[index] = true;
        }
        return cache.cells[index];
    }

    Risk RowRisk(size_t row) const override {
        Cache& cache = cache_[row];
        if (!cache.riskDone) {
            cache.risk = Traits::RiskOf(items_[row]);
            cache.riskDone = true;
        }
        return cache.risk;
    }

    const std::wstring& SearchText(size_t row) const override {
        Cache& cache = cache_[row];
        if (!cache.searchDone) {
            cache.search.reserve(160);
            for (size_t column = 0; column < columns_; ++column) {
                if (column != 0) {
                    cache.search.push_back(L' ');
                }
                cache.search += CellText(row, static_cast<int>(column));
            }
            cache.searchDone = true;
        }
        return cache.search;
    }

    std::wstring Details(size_t row) const override { return Traits::Details(items_[row], *this); }

    std::wstring Key(size_t row) const {
        if constexpr (detail::HasKey<Traits, T>::value) {
            return Traits::Key(items_[row]);
        } else {
            return std::to_wstring(row);
        }
    }

    // LessThan receives row indexes so Traits can use the cached CellText for string columns.
    bool LessThan(size_t a, size_t b, int column) const override {
        if constexpr (detail::HasLessThan<Traits, TListModel<T, Traits>>::value) {
            return Traits::LessThan(a, b, column, *this);
        } else {
            return NaturalCellLess(*this, a, b, column);
        }
    }
    void FillContextMenu(HMENU menu, const std::vector<size_t>& rows) const override {
        ListModel::Menu().Reset(menu);
        if constexpr (detail::HasFillContextMenu<Traits, TListModel<T, Traits>>::value) {
            Traits::FillContextMenu(menu, *this, rows);
        }
    }
    bool InvokeCommand(int command, const std::vector<size_t>& rows) override {
        if constexpr (detail::HasInvokeCommand<Traits, TListModel<T, Traits>>::value) {
            return Traits::InvokeCommand(command, *this, rows);
        } else {
            return false;
        }
    }

private:
    struct Cache {
        std::vector<std::wstring> cells;
        std::vector<bool> done;
        std::wstring search;
        Risk risk = Risk::None;
        bool riskDone = false;
        bool searchDone = false;
    };

    std::vector<T> items_;
    mutable std::vector<Cache> cache_;
    size_t columns_ = 0;
};

}  // namespace wh::ui

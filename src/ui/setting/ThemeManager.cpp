#include <QStyle>
#include <QApplication>
#include <QFile>
#include <QFont>
#include <QPalette>
#include <QColor>
#include <QMap>
#include <QTimer>
#include <QScopedValueRollback>
#include <QPointer>
#include <QScopeGuard>
#include <QAbstractScrollArea>
#include <QEvent>
#include <QScroller>
#include <QStyledItemDelegate>
#include <QStyleOptionViewItem>
#include <QAbstractItemView>
#include <QPlainTextEdit>
#include <QTextEdit>

#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
#include <QStyleHints>
#endif

#ifdef Q_OS_MACOS
#include <QEvent>
#include <QFormLayout>
#include <QWidget>
#endif

#include <algorithm>
#include <cmath>
#include <typeinfo>

#include "include/ui/setting/ThemeManager.hpp"
#include "include/ui/widget/NewHome.hpp"
#include "include/global/Configs.hpp"

#include <QGlobalStatic>

Q_GLOBAL_STATIC(ThemeManager, themeManagerInstance)

ThemeManager *themeManager() {
    return themeManagerInstance();
}

extern QString ReadFileText(const QString &path);

struct ThemeColors {
    QColor window, windowText;
    QColor base, alternateBase;
    QColor text;
    QColor button, buttonText;
    QColor brightText;
    QColor highlight, highlightedText;
    QColor link;            // also the running row's header mark
    QColor tooltipBase, tooltipText;
    QColor placeholder;
    QColor disabledText;
    QColor runningRow;      // between the sheet's row stripes and its selection fill
};

static QPalette buildThemePalette(const ThemeColors &c) {
    QPalette p;

    const auto setAll = [&](QPalette::ColorRole role, const QColor &col) {
        p.setColor(QPalette::Active, role, col);
        p.setColor(QPalette::Inactive, role, col);
        p.setColor(QPalette::Disabled, role, col);
    };

    setAll(QPalette::Window,          c.window);
    setAll(QPalette::WindowText,      c.windowText);
    setAll(QPalette::Base,            c.base);
    setAll(QPalette::AlternateBase,   c.alternateBase);
    setAll(QPalette::Text,            c.text);
    setAll(QPalette::Button,          c.button);
    setAll(QPalette::ButtonText,      c.buttonText);
    setAll(QPalette::BrightText,      c.brightText);
    setAll(QPalette::ToolTipBase,     c.tooltipBase);
    setAll(QPalette::ToolTipText,     c.tooltipText);
    setAll(QPalette::Highlight,       c.highlight);
    setAll(QPalette::HighlightedText, c.highlightedText);
    setAll(QPalette::Link,            c.link);
    setAll(QPalette::LinkVisited,     c.link);
    setAll(QPalette::PlaceholderText, c.placeholder);

    // Frames and bevels the stylesheet doesn't cover fall back to Qt's light defaults otherwise.
    setAll(QPalette::Light,    c.button.lighter(130));
    setAll(QPalette::Midlight, c.button.lighter(115));
    setAll(QPalette::Mid,      c.button.darker(130));
    setAll(QPalette::Dark,     c.button.darker(160));
    setAll(QPalette::Shadow,   c.window.darker(180));

    // Must follow setAll(), which wrote the Disabled group too.
    p.setColor(QPalette::Disabled, QPalette::WindowText,      c.disabledText);
    p.setColor(QPalette::Disabled, QPalette::Text,            c.disabledText);
    p.setColor(QPalette::Disabled, QPalette::ButtonText,      c.disabledText);
    p.setColor(QPalette::Disabled, QPalette::HighlightedText, c.disabledText);
    p.setColor(QPalette::Disabled, QPalette::Link,            c.disabledText);

    return p;
}

// The keys define "custom theme".
static const QMap<QString, ThemeColors> &customThemes() {
    static const QMap<QString, ThemeColors> themes = [] {
        QMap<QString, ThemeColors> m;

        m["system oled"] = {
            .window = "#000000", .windowText = "#F2F5F8",
            .base = "#000000", .alternateBase = "#0D0F12",
            .text = "#F2F5F8",
            .button = "#171A1E", .buttonText = "#F2F5F8",
            .brightText = "#FFFFFF",
            .highlight = "#FFFFFF", .highlightedText = "#000000",
            .link = "#61C5FF",
            .tooltipBase = "#191D22", .tooltipText = "#FFFFFF",
            .placeholder = "#9CA7B2", .disabledText = "#808891",
            .runningRow = "#092738",
        };

        m["flatgray"] = {
            .window = "#FFFFFF", .windowText = "#57595B",
            .base = "#FFFFFF", .alternateBase = "#F6F6F6",
            .text = "#57595B",
            .button = "#F2F2F2", .buttonText = "#57595B",
            .brightText = "#FFFFFF",
            .highlight = "#D6D6D6", .highlightedText = "#2D2F31",
            .link = "#2A6CB0",
            .tooltipBase = "#FFFFFF", .tooltipText = "#57595B",
            .placeholder = "#9AA0A6", .disabledText = "#B0B0B0",
            .runningRow = "#CADAEB",
        };

        m["lightblue"] = {
            .window = "#EAF7FF", .windowText = "#386487",
            .base = "#FFFFFF", .alternateBase = "#DAEFFF",
            .text = "#386487",
            .button = "#DEF0FE", .buttonText = "#386487",
            .brightText = "#FFFFFF",
            .highlight = "#C0DCF2", .highlightedText = "#1B3B57",
            .link = "#1D6FB8",
            .tooltipBase = "#EAF7FF", .tooltipText = "#386487",
            .placeholder = "#7F9DB5", .disabledText = "#A6BCCE",
            .runningRow = "#B7D5ED",
        };

        m["softpink"] = {
            .window = "#FFF0FB", .windowText = "#883983",
            .base = "#FFFFFF", .alternateBase = "#FBDDF5",
            .text = "#883983",
            .button = "#FCE1F6", .buttonText = "#883983",
            .brightText = "#FFFFFF",
            .highlight = "#F1C1E7", .highlightedText = "#5A2456",
            .link = "#B92BA6",
            .tooltipBase = "#FFF0FB", .tooltipText = "#883983",
            .placeholder = "#C08BBA", .disabledText = "#CBA6C6",
            .runningRow = "#EEBFE6",
        };

        m["blacksoft"] = {
            .window = "#444444", .windowText = "#DCDCDC",
            .base = "#444444", .alternateBase = "#525252",
            .text = "#DCDCDC",
            .button = "#484848", .buttonText = "#DCDCDC",
            .brightText = "#FFFFFF",
            .highlight = "#646464", .highlightedText = "#FFFFFF",
            .link = "#5AB0FF",
            .tooltipBase = "#484848", .tooltipText = "#DCDCDC",
            .placeholder = "#9A9A9A", .disabledText = "#808080",
            .runningRow = "#4B647C",
        };

        // Mirrors the bundled darkstyle.qss.
        m["qdarkstyle"] = {
            .window = "#19232D", .windowText = "#DFE1E2",
            .base = "#19232D", .alternateBase = "#37414F",
            .text = "#DFE1E2",
            .button = "#455364", .buttonText = "#DFE1E2",
            .brightText = "#FFFFFF",
            .highlight = "#346792", .highlightedText = "#DFE1E2",
            .link = "#6FC0FF",
            .tooltipBase = "#346792", .tooltipText = "#DFE1E2",
            .placeholder = "#9DA9B5", .disabledText = "#788D9C",
            .runningRow = "#2E4A62",
        };

        return m;
    }();
    return themes;
}

static double relLuminance(const QColor &c) {
    const auto channel = [](double v) {
        v /= 255.0;
        return v <= 0.03928 ? v / 12.92 : std::pow((v + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * channel(c.red()) + 0.7152 * channel(c.green()) + 0.0722 * channel(c.blue());
}

static double contrastRatio(const QColor &a, const QColor &b) {
    const double la = relLuminance(a), lb = relLuminance(b);
    return (std::max(la, lb) + 0.05) / (std::min(la, lb) + 0.05);
}

static QColor blendToward(const QColor &from, const QColor &to, double keep) {
    return QColor::fromRgbF(from.redF()   * keep + to.redF()   * (1 - keep),
                            from.greenF() * keep + to.greenF() * (1 - keep),
                            from.blueF()  * keep + to.blueF()  * (1 - keep));
}

// Walks HSL lightness away from `surface` until the ratio is met; hue and saturation survive.
static QColor separate(QColor c, const QColor &surface, double target) {
    const int dir = relLuminance(surface) > 0.5 ? -1 : 1;
    for (int i = 0; i < 24 && contrastRatio(c, surface) < target; ++i) {
        int h, s, l, a;
        c.getHsl(&h, &s, &l, &a);
        const int next = qBound(0, l + dir * 10, 255);
        if (next == l) break;
        c.setHsl(h < 0 ? 0 : h, s, next, a); // getHsl reports -1 for achromatic; s is 0 there anyway
    }
    return c;
}

static QColor paletteAccent(const QPalette &pal) {
#if QT_VERSION >= QT_VERSION_CHECK(6, 6, 0)
    return pal.color(QPalette::Active, QPalette::Accent);
#else
    return pal.color(QPalette::Active, QPalette::Highlight);
#endif
}

// Prefers a surface the theme already defines, so the chip looks native to it; falls back to
// stepping the window itself and mixing in a trace of accent.
static QColor selectedFill(const QPalette &pal, const QColor &surface, const QColor &onSurface,
                           const QColor &accent) {
    for (const auto role : {QPalette::AlternateBase, QPalette::Base, QPalette::Button, QPalette::Midlight}) {
        const QColor c = pal.color(QPalette::Active, role);
        if (contrastRatio(c, surface) >= 1.35 && contrastRatio(onSurface, c) >= 4.5) return c;
    }
    return blendToward(accent, separate(surface, surface, 1.5), 0.22);
}

static ThemeTokens resolveTokens(const QPalette &pal) {
    ThemeTokens t;
    t.surface   = pal.color(QPalette::Active, QPalette::Window);
    t.onSurface = pal.color(QPalette::Active, QPalette::WindowText);

    t.accent  = separate(paletteAccent(pal), t.surface, 3.0);
    t.muted   = separate(blendToward(t.onSurface, t.surface, 0.62), t.surface, 4.0);
    t.tag     = separate(QColor(0xFB, 0x72, 0x99), t.surface, 4.0);
    t.danger  = separate(QColor(0xC6, 0x28, 0x28), t.surface, 4.5);
    // 4.5 would darken it to brown on a light surface; 3.0 keeps it reading as yellow.
    t.warning = separate(QColor(0xE0, 0x9B, 0x1A), t.surface, 3.0);
    t.success = separate(QColor(0x2E, 0x7D, 0x32), t.surface, 4.5);
    t.info    = separate(QColor(0x32, 0x99, 0xFF), t.surface, 4.0);
    const std::array<QColor, 5> series{QColor(0x2A, 0x78, 0xD6), QColor(0xEB, 0x68, 0x34), QColor(0x1B, 0xAF, 0x7A),
                                       QColor(0xE0, 0x69, 0x9A), QColor(0x5B, 0x4B, 0xC4)};
    for (size_t i = 0; i < series.size(); ++i) t.chartSeries[i] = separate(series[i], t.surface, 3.0);
    t.chartContext = separate(QColor(0x7D, 0x87, 0x96), t.surface, 3.0);
    return t;
}

// Literal hex only, so no rule here can resolve against the wrong palette or be served stale
// from QStyleSheetStyle's render-rule cache.
static QString overlayStyleSheet(const ThemeTokens &t) {
    const auto hex = [](const QColor &c) { return c.name(QColor::HexRgb); };
    QString sheet = QStringLiteral(
        "*[colorRole=\"muted\"] { color: %1; }\n"
        "*[colorRole=\"tag\"] { color: %2; }\n"
        "*[colorRole=\"danger\"] { color: %3; }\n"
        "*[colorRole=\"success\"] { color: %4; }\n"
        // Colour only: any border rule makes QStyleSheetStyle replace the native frame.
        "QLineEdit[invalid=\"true\"], QLineEdit[invalid=\"true\"]:focus, QLineEdit[invalid=\"true\"]:hover,\n"
        "QPlainTextEdit[invalid=\"true\"], QTextEdit[invalid=\"true\"],\n"
        "QAbstractSpinBox[invalid=\"true\"], QAbstractSpinBox[invalid=\"true\"]:focus, QAbstractSpinBox[invalid=\"true\"]:hover { color: %3; }\n"
        // A menu-style popup paints its items under the combo's rule, as :active and never :editable or :read-only.
        "QComboBox[invalid=\"true\"]:editable, QComboBox[invalid=\"true\"]:editable:focus, QComboBox[invalid=\"true\"]:editable:hover,\n"
        "QComboBox[invalid=\"true\"]:read-only, QComboBox[invalid=\"true\"]:read-only:focus, QComboBox[invalid=\"true\"]:read-only:hover,\n"
        // Qt polishes a non-editable combo's inactive palette without :read-only.
        "QComboBox[invalid=\"true\"]:!editable:!active { color: %3; }\n"
    ).arg(hex(t.muted), hex(t.tag), hex(t.danger), hex(t.success));
#ifdef Q_OS_MACOS
    // QMacStyle centres non-document tabs and elides them instead of scrolling.
    sheet += QStringLiteral(
        "QTabWidget::tab-bar { alignment: left; }\n"
        "QTabBar { tabbar-prefer-no-arrows: 0; tabbar-elide-mode: %1; }\n"
    ).arg(int(Qt::ElideNone));
#endif
    return sheet;
}

static QColor paneBorder(const ThemeTokens &t) {
    return separate(blendToward(t.onSurface, t.surface, 0.32), t.surface, 1.9);
}

// windows11 insets the first tab, never opens the selected one into the pane (zero base overlap) and marks it with a 45% fill.
static QString windows11TabStyleSheet(const QPalette &pal, const ThemeTokens &t) {
    const auto hex = [](const QColor &c) { return c.name(QColor::HexRgb); };
    const QColor border = paneBorder(t);
    const QColor hover = separate(blendToward(t.accent, t.surface, 0.10), t.surface, 1.10);
    QColor selected = selectedFill(pal, t.surface, t.onSurface, t.accent);
    // Readability of onSurface on the chip outranks how far the chip sits from the window.
    for (int i = 0; i < 8 && contrastRatio(t.onSurface, selected) < 4.5; ++i) {
        selected = blendToward(selected, t.surface, 0.6);
    }
    return QStringLiteral(
        "QTabWidget::pane { margin-top: 1px; border: 1px solid %1; border-radius: 4px; background: %7; }\n"
        "#profilesTableView, #masterLogBrowser, #connections { border: none; }\n"
        "QTabBar { background: transparent; qproperty-drawBase: 0; }\n"
        "QTabBar::tab {\n"
        "    background: transparent;\n"
        "    color: %2;\n"
        "    border: 1px solid %1;\n"
        "    border-radius: 4px;\n"
        "    padding: 2px 6px;\n"
        "    margin-right: 1px;\n"
        "}\n"
        "QTabBar::tab:hover:!selected { background: %3; }\n"
        "QTabBar::tab:selected { background: %4; color: %2; border: 1px solid %5; }\n"
        "QTabBar::tab:disabled { color: %6; }\n"
    ).arg(hex(border), hex(t.onSurface), hex(hover), hex(selected), hex(t.accent), hex(t.muted),
          hex(pal.color(QPalette::Active, QPalette::Base)));
}

// QMacStyle cuts its pane border where its own centred tab bar would be (clipTabBarFrame), so the sheet draws the pane.
static QString macPaneStyleSheet(const ThemeTokens &t) {
    return QStringLiteral(
        "QTabWidget::pane { border: 1px solid %1; border-radius: 6px; }\n"
        "#profilesTableView, #masterLogBrowser, #connections { border: none; }\n"
    ).arg(paneBorder(t).name(QColor::HexRgb));
}

// Every state is one image of the same set and size: a border-drawn unchecked box next to the checked picture
// (its own box inside a 32 px image) made the two look different in size. Check boxes in lists, tables and
// group titles get the same pictures.
static QString oledIndicators() {
    static const QStringList owners{"QCheckBox", "QAbstractItemView", "QGroupBox"};
    QString rules;
    const auto rule = [&](const QString &state, const QString &body) {
        QStringList selectors;
        for (const auto &owner : owners) selectors << owner + "::indicator" + state;
        rules += selectors.join(", ") + " { " + body + " }";
    };
    rule({}, "width: 16px; height: 16px; border: none; background: transparent;");
    const QPair<QString, QString> images[] = {
        {":unchecked", "checkbox_unchecked"}, {":unchecked:hover", "checkbox_unchecked_focus"},
        {":unchecked:disabled", "checkbox_unchecked_disabled"}, {":checked", "checkbox_checked"},
        {":checked:hover", "checkbox_checked_focus"}, {":checked:disabled", "checkbox_checked_disabled"},
        {":indeterminate", "checkbox_indeterminate"}};
    for (const auto &[state, image] : images) rule(state, "image: url(:/qss_icons/dark/rc/" + image + ".png);");
    return rules;
}

// Windows 11 frames the current cell in white even when it is not selected. Where a selection already shows the place,
// the frame is left out; a list without one keeps it for the keyboard.
class PlainItemDelegate : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    static void install(QAbstractItemView *view) {
        const auto *current = view ? view->itemDelegate() : nullptr;
        // Only over the delegate every view is born with, never over a list's own one.
        if (!current || typeid(*current) != typeid(QStyledItemDelegate) || view->selectionMode() == QAbstractItemView::NoSelection) return;
        view->setItemDelegate(new PlainItemDelegate(view));
    }

protected:
    void initStyleOption(QStyleOptionViewItem *option, const QModelIndex &index) const override {
        QStyledItemDelegate::initStyleOption(option, index);
        option->state &= ~QStyle::State_HasFocus;
    }
};

// A finger drag on a touch screen scrolls every list and page, as it does in the mobile client. Without a
// scroller Qt turns the touch into a mouse drag, which selects rows instead of scrolling. Touch only:
// the mouse and the wheel keep their behaviour.
class TouchScrolling : public QObject {
public:
    using QObject::QObject;

    // Scroll areas built before the filter was installed.
    static void grabExisting() {
        for (auto *widget : QApplication::allWidgets()) grab(qobject_cast<QAbstractScrollArea *>(widget));
    }

protected:
    bool eventFilter(QObject *watched, QEvent *event) override {
        if (event->type() == QEvent::Polish) {
            grab(qobject_cast<QAbstractScrollArea *>(watched));
            PlainItemDelegate::install(qobject_cast<QAbstractItemView *>(watched));
        }
        return false;
    }

private:
    static void grab(QAbstractScrollArea *area) {
        // In a text field a drag selects text, as the log and editors need.
        if (!area || !area->viewport() || area->property("rawlineTouchScroll").toBool() ||
            qobject_cast<QTextEdit *>(area) || qobject_cast<QPlainTextEdit *>(area)) return;
        area->setProperty("rawlineTouchScroll", true);
        // Kinetic scrolling by whole rows jumps; by pixels it follows the finger.
        if (auto *view = qobject_cast<QAbstractItemView *>(area)) {
            view->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
            view->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
        }
        QScroller::grabGesture(area->viewport(), QScroller::TouchGesture);
    }
};

#ifdef Q_OS_MACOS
// Rewrites only values equal to QMacStyle's form defaults: centred form, right-aligned labels, fields at size hint.
class UniformFormLayouts : public QObject {
public:
    using QObject::QObject;

protected:
    bool eventFilter(QObject *watched, QEvent *event) override {
        if (event->type() == QEvent::Polish && watched->isWidgetType()) {
            if (auto *layout = static_cast<QWidget *>(watched)->layout()) {
                normalize(qobject_cast<QFormLayout *>(layout));
                for (auto *form : layout->findChildren<QFormLayout *>()) normalize(form);
            }
        }
        return false;
    }

private:
    static void normalize(QFormLayout *form) {
        if (!form) return;
        if (form->fieldGrowthPolicy() == QFormLayout::FieldsStayAtSizeHint)
            form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
        if (form->formAlignment() == (Qt::AlignHCenter | Qt::AlignTop))
            form->setFormAlignment(Qt::AlignLeft | Qt::AlignTop);
        if (form->labelAlignment() == Qt::AlignRight)
            form->setLabelAlignment(Qt::AlignLeft);
    }
};
#endif

#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
// The native title bars follow the requested scheme; each request re-reads the whole platform theme, so repeats are skipped.
static void requestColorScheme(Qt::ColorScheme scheme) {
    static auto requested = Qt::ColorScheme::Unknown;
    if (scheme == requested) return;
    requested = scheme;
    qApp->styleHints()->setColorScheme(scheme);
}
#endif

bool ThemeManager::FollowsSystemColorScheme(const QString &theme) const {
    return !NewStyle::isTheme(theme) && !customThemes().contains(theme.toLower());
}

void ThemeManager::ApplyTheme(const QString &theme, bool force) {
    // A scheme request re-enters through MainWindow's colorSchemeChanged handler; the outer call finishes the job.
    if (applying) return;
    const QScopedValueRollback guard(applying, true);

    if (this->system_style_name.isEmpty()) {
        this->system_style_name = qApp->style()->name();
        this->system_palette = qApp->palette();
        qApp->installEventFilter(new TouchScrolling(qApp));
        TouchScrolling::grabExisting();
#ifdef Q_OS_MACOS
        qApp->installEventFilter(new UniformFormLayouts(qApp));
#endif
    }

    if (this->current_theme == theme && !force) {
        return;
    }

    const auto lowerTheme = theme.toLower();
    const auto &themes = customThemes();
    const bool leavingNew = NewStyle::isTheme(current_theme);
    const bool enteringNew = NewStyle::isTheme(theme);
    const bool leavingCustom = themes.contains(current_theme.toLower()) || leavingNew;
    const bool enteringCustom = themes.contains(lowerTheme);
    const ThemeColors colors = themes.value(lowerTheme);
    const QColor newGround = leavingNew ? NewStyle::background() : QColor();
    NewStyle::setTheme(theme);

    // The switch restyles in steps (sheet off, style, palette, sheet twice); a visible window painted between them
    // showed the old look's pieces for a moment. Windows are frozen until the new look is complete, then paint once.
    QList<QPointer<QWidget>> frozen;
    for (auto *window : QApplication::topLevelWidgets()) {
        if (window->isVisible() && window->updatesEnabled()) {
            window->setUpdatesEnabled(false);
            frozen << window;
        }
    }
    const auto thaw = [&frozen] {
        for (const auto &window : std::as_const(frozen)) if (window) window->setUpdatesEnabled(true);
        frozen.clear();
    };
    const auto thawOnExit = qScopeGuard(thaw);

    QString themeSheet;
    bool windows11Tabs = false;
    bool macosPane = false;

    if (enteringNew) {
        // The new interface draws itself; Fusion follows its palette and sheet everywhere else.
        qApp->setStyleSheet("");
        qApp->setStyle(NewStyle::createStyle());
        qApp->setPalette(NewStyle::palette());
        themeSheet = NewStyle::styleSheet();
        if (!leavingNew) system_font_family = qApp->font().family();
        if (Configs::dataManager->settingsRepo->font.isEmpty()) {
            auto font = qApp->font();
            font.setFamily(NewStyle::fontFamily());
            qApp->setFont(font);
        }
    } else if (enteringCustom) {
        if (leavingNew || lowerTheme == "system oled") {
            qApp->setStyleSheet("");
            qApp->setStyle(system_style_name);
        }
        // The whole palette goes on first, or a colour role leaks from Qt or the previous theme.
        ThemeColors applied = colors;
        if (lowerTheme == "system oled") {
            // The system's own selection (accent and its text), not a white bar on black.
            // A light accent (Windows 11 dark mode uses #4CC2FF) stays as it is and gets dark text instead.
            const QColor accent = system_palette.color(QPalette::Active, QPalette::Highlight);
            applied.highlight = accent.isValid() ? accent : QColor("#0078D4");
            const QColor light = Qt::white, dark = Qt::black;
            applied.highlightedText = contrastRatio(light, applied.highlight) >= contrastRatio(dark, applied.highlight) ? light : dark;
        }
        qApp->setPalette(buildThemePalette(applied));
#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
        // After the palette: Qt darkens a title bar only while the app palette is dark.
        requestColorScheme(colors.windowText.lightness() > colors.window.lightness() ? Qt::ColorScheme::Dark : Qt::ColorScheme::Light);
#endif
        if (lowerTheme == "system oled") {
#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
            // Qt gives the tick a column of its own in a menu that has ticks.
            const auto menuItem = QStringLiteral("QMenu::item { background: transparent; padding: 5px 28px 5px 14px; }");
#else
            const auto menuItem = QStringLiteral("QMenu::item { background: transparent; padding: 5px 28px 5px 34px; }");
#endif
            // Native controls may ignore the application palette when the OS is light.
            themeSheet = QStringLiteral(
                "QMenuBar, QMenu, QToolBar, QStatusBar, QTabWidget::pane { background: #000000; color: #F2F5F8; }"
                "QTabWidget::pane { border: 1px solid #444B54; }"
                "QHeaderView::section { border: 1px solid #343B43; padding: 2px; }")
                + oledIndicators() + menuItem + QStringLiteral(
                // Selection keeps the system's own colours (palette Highlight); only hover is a soft step up.
                "QHeaderView::section, QTabBar::tab, QToolButton, QPushButton, QComboBox { background: #171A1E; color: #F2F5F8; }"
                "QToolButton:hover, QPushButton:hover, QTabBar::tab:hover { background: #262B31; }"
                "QTabBar::tab:selected { background: #000000; }"
                "QAbstractItemView, QLineEdit, QTextEdit, QPlainTextEdit, QAbstractSpinBox { background: black; color: #F2F5F8; }"
                "QWidget:disabled, QMenu::item:disabled, QTabBar::tab:disabled { color: #909AA6; }"
                // A styled QMenu is drawn by the sheet: without item rules its hover was all but invisible and its
                // shortcut column had no gap, so a long title ran into its shortcut. Hover is the buttons' soft grey.
                "QMenu { border: 1px solid #343B43; padding: 4px 0px; }"
                "QMenu::indicator { width: 16px; height: 16px; left: 10px; }"
                "QMenu::indicator:checked { image: url(:/icon/material/menu-check.png); }"
                "QMenu::item:selected { background: #262B31; color: #F2F5F8; }"
                "QMenu::item:disabled:selected { background: #171A1E; color: #909AA6; }"
                "QMenu::separator { height: 1px; background: #343B43; margin: 4px 8px; }"
                "QMenuBar::item { background: transparent; padding: 4px 8px; }"
                "QMenuBar::item:selected, QMenuBar::item:pressed { background: #262B31; }");
            windows11Tabs = system_style_name.compare(QStringLiteral("windows11"), Qt::CaseInsensitive) == 0;
            macosPane = system_style_name.compare(QStringLiteral("macos"), Qt::CaseInsensitive) == 0;
        } else {
            themeSheet = lowerTheme == "qdarkstyle" ? ReadFileText(":/qdarkstyle/dark/darkstyle.qss")
                                                : ReadFileText(":/qss/" + lowerTheme + ".css");
        }
    } else {
#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
        // Before restyling: a style takes its palette from the platform theme, which honours the requested scheme.
        requestColorScheme(Qt::ColorScheme::Unknown);
#endif
        if (leavingCustom) {
            // Drop the outgoing sheet before restyling, or its rules paint a frame against the
            // incoming palette. A QStyleFactory style owns its own palette.
            qApp->setStyleSheet("");
            qApp->setPalette(system_palette);
        }
        const QString styleName = lowerTheme == "system" ? system_style_name : theme;
        qApp->setStyle(styleName);
        // The new look's ground must not outlive it: if the palette did not come back, the saved one goes on whole.
        if (leavingNew && qApp->palette().color(QPalette::Active, QPalette::Window) == newGround &&
            system_palette.color(QPalette::Active, QPalette::Window) != newGround) {
            QPalette whole = system_palette;
            whole.setResolveMask(~QPalette::ResolveMask(0));
            qApp->setPalette(whole);
        }
        windows11Tabs = styleName.compare(QStringLiteral("windows11"), Qt::CaseInsensitive) == 0;
        macosPane = styleName.compare(QStringLiteral("macos"), Qt::CaseInsensitive) == 0;
    }

    if (leavingNew && !enteringNew && !system_font_family.isEmpty() && Configs::dataManager->settingsRepo->font.isEmpty()) {
        auto font = qApp->font();
        font.setFamily(system_font_family);
        qApp->setFont(font);
    }

    // After setStyle(), which reinstalls the style's palette. Setting the sheet last is also
    // what clears the render-rule cache; a bare setPalette() does not.
    tokens = resolveTokens(qApp->palette());
    if (enteringCustom) {
        tokens.runningRow = colors.runningRow;
        tokens.onRunningRow = separate(colors.link, colors.runningRow, 4.5);
        tokens.runningMark = colors.link;
        const QColor light = Qt::white, dark(0x1E, 0x1E, 0x1E);
        tokens.onRunningMark = contrastRatio(light, colors.link) >= contrastRatio(dark, colors.link) ? light : dark;
    }
    QString sheet = themeSheet + overlayStyleSheet(tokens);
    if (windows11Tabs) sheet += windows11TabStyleSheet(qApp->palette(), tokens);
    if (macosPane) sheet += macPaneStyleSheet(tokens);
    qApp->setStyleSheet(sheet);

    // Every setStyle() above - setStyleSheet() runs one itself whenever it installs or drops the
    // proxy - refills Qt's per-class platform font table (QMenu/QAbstractItemView/QMessageBox...),
    // which outranks the app font. Re-asserting the font drops the table; the second sheet call is
    // a plain repolish that re-resolves the widgets the table already stamped (#1829).
    qApp->setFont(qApp->font());
    qApp->setStyleSheet(sheet);

    current_theme = theme;
    standardIcons.clear();
    // Loaded with the restyle, so the next dialog's validation marks don't pay for them.
    for (const auto pixmap : {QStyle::SP_MessageBoxCritical, QStyle::SP_MessageBoxWarning}) standardIcon(pixmap);

    emit themeChanged(theme);
    thaw();

#ifdef Q_OS_WIN
    for (auto *window : QApplication::topLevelWidgets()) {
        if (window->isVisible()) NewStyle::themeFrame(window);
    }
#else
    // Leaving the new look also re-creates the window without its own frame; applying the classic theme once more
    // after that, on a settled window, gives it exactly the state a start with this theme gives.
    if (leavingNew && !enteringNew) {
        QTimer::singleShot(0, this, [this, theme] { if (current_theme == theme) ApplyTheme(theme, true); });
    }
#endif
}

QIcon ThemeManager::standardIcon(QStyle::StandardPixmap pixmap) {
    auto it = standardIcons.constFind(pixmap);
    if (it == standardIcons.constEnd()) it = standardIcons.insert(pixmap, QApplication::style()->standardIcon(pixmap));
    return *it;
}

// LanGuard C++ GUI (Qt 6 Widgets).
//
// Scanning runs on a QThread worker; results arrive by signal and are applied on the GUI thread.
// A /24 sweep takes seconds, and doing it inline freezes the window - which reads as a crash.
//
// The enforcement buttons are disabled when the process is not elevated, and the reason is
// shown in the header. A button that silently does nothing is worse than one that explains why.

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

#include "languard.hpp"

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMainWindow>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QThread>
#include <QVBoxLayout>
#include <QWidget>

#include <memory>

using namespace languard;

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

const char* kDark = R"(
QMainWindow, QWidget { background:#0f1115; color:#e6e9ef; }
QLabel { color:#e6e9ef; }
QPushButton { background:#171a21; border:1px solid #262b36; border-radius:6px;
              padding:5px 11px; color:#e6e9ef; }
QPushButton:hover:enabled { border-color:#4c8dff; }
QPushButton:disabled { color:#5a6274; border-color:#1e222b; }
QComboBox { background:#171a21; border:1px solid #262b36; border-radius:6px; padding:3px 8px; }
QTableWidget { background:#171a21; gridline-color:#262b36; border:1px solid #262b36;
               border-radius:6px; }
QHeaderView::section { background:#171a21; color:#8b93a7; border:none;
                       border-bottom:1px solid #262b36; padding:6px; }
QTableWidget::item:selected { background:#28467e; }
QPlainTextEdit { background:#171a21; border:1px solid #262b36; border-radius:6px;
                 color:#8b93a7; }
)";

// Worker: owns the scan so the GUI thread never blocks.
class ScanWorker : public QThread {
    Q_OBJECT
public:
    explicit ScanWorker(Interface lan, QObject* parent = nullptr)
        : QThread(parent), lan_(std::move(lan)) {}

signals:
    void finished(double devices, double findings);
    void failed(const QString& message);
    void deviceList(const QStringList& rows);

protected:
    void run() override {
        try {
            Scanner sc(lan_);
            auto [devices, findings] = sc.run(true, true);
            emit finished(static_cast<double>(devices.size()),
                          static_cast<double>(findings.size()));
        } catch (const std::exception& e) {
            emit failed(QString::fromUtf8(e.what()));
        }
    }

private:
    Interface lan_;
};

}  // namespace

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    MainWindow() {
        setWindowTitle(QString("%1 %2").arg(APP, VERSION));
        resize(1180, 740);
        setStyleSheet(kDark);
        buildUi();
        detectLan();
        reload();
    }

    ~MainWindow() override {
        if (worker_ && worker_->isRunning()) {
            worker_->quit();
            worker_->wait(3000);
        }
    }

private slots:
    void startScan() {
        if (!lan_ || worker_) return;
        scanBtn_->setEnabled(false);
        log("starting scan...");
        worker_ = new ScanWorker(*lan_, this);
        connect(worker_, &ScanWorker::finished, this, [this](double d, double f) {
            log(QString("scan complete: %1 devices, %2 findings").arg(d).arg(f));
            finishWorker();
            reload();
        });
        connect(worker_, &ScanWorker::failed, this, [this](const QString& msg) {
            log("scan failed: " + msg);
            finishWorker();
        });
        worker_->start();
    }

private:
    void buildUi() {
        auto* central = new QWidget(this);
        auto* outer = new QVBoxLayout(central);

        auto* headerRow = new QHBoxLayout();
        lanLabel_ = new QLabel("LAN: detecting...");
        lanLabel_->setStyleSheet("font-weight:bold; font-size:11pt;");
        headerRow->addWidget(lanLabel_);
        headerRow->addStretch(1);

        privLabel_ = new QLabel();
        if (is_elevated()) {
            privLabel_->setText("Administrator - blocks enabled");
            privLabel_->setStyleSheet("color:#4ade80;");
        } else {
            privLabel_->setText("Not elevated - read-only");
            privLabel_->setStyleSheet("color:#d29922;");
        }
        headerRow->addWidget(privLabel_);

        scanBtn_ = new QPushButton("Scan network");
        connect(scanBtn_, &QPushButton::clicked, this, &MainWindow::startScan);
        headerRow->addWidget(scanBtn_);
        outer->addLayout(headerRow);

        summary_ = new QLabel();
        outer->addWidget(summary_);

        auto* actions = new QHBoxLayout();
        filter_ = new QComboBox();
        filter_->addItems({"all", "active", "idle", "gone"});
        connect(filter_, &QComboBox::currentTextChanged, this, [this] { render(); });
        actions->addWidget(new QLabel("Filter:"));
        actions->addWidget(filter_);

        blockBtn_ = new QPushButton("Block all traffic");
        closePortBtn_ = new QPushButton("Close port 3389");
        unblockBtn_ = new QPushButton("Unblock");
        connect(blockBtn_, &QPushButton::clicked, this, &MainWindow::blockSelected);
        connect(closePortBtn_, &QPushButton::clicked, this, &MainWindow::closePortSelected);
        connect(unblockBtn_, &QPushButton::clicked, this, &MainWindow::unblockSelected);
        actions->addWidget(blockBtn_);
        actions->addWidget(closePortBtn_);
        actions->addWidget(unblockBtn_);
        actions->addStretch(1);
        outer->addLayout(actions);

        table_ = new QTableWidget(0, 7);
        table_->setHorizontalHeaderLabels(
            {"State", "IP", "MAC", "Vendor", "Last seen", "Risk", "Ports"});
        table_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        table_->horizontalHeader()->setStretchLastSection(true);
        table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        table_->setSelectionMode(QAbstractItemView::SingleSelection);
        table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        connect(table_, &QTableWidget::itemSelectionChanged, this, [this] { updateButtons(); });
        outer->addWidget(table_, 1);

        logView_ = new QPlainTextEdit();
        logView_->setReadOnly(true);
        logView_->setMaximumHeight(140);
        outer->addWidget(logView_);

        setCentralWidget(central);
        updateButtons();
    }

    void detectLan() {
        try {
            lan_ = pick_lan();
            lanLabel_->setText(QString("LAN: %1/%2   gateway %3")
                                   .arg(qs(lan_->address))
                                   .arg(lan_->prefix)
                                   .arg(lan_->gateway ? qs(*lan_->gateway) : "none"));
            log("interface: " + qs(lan_->description));
        } catch (const std::exception& e) {
            lan_.reset();
            lanLabel_->setText("LAN: not found");
            log(QString::fromUtf8(e.what()));
            scanBtn_->setEnabled(false);
        }
    }

    void reload() {
        Inventory inv;
        devices_ = inv.all();
        render();
    }

    void render() {
        const QString want = filter_ ? filter_->currentText() : "all";
        table_->setRowCount(0);
        int active = 0, idle = 0, gone = 0;
        for (auto& d : devices_) {
            if (d.state == "active") ++active;
            else if (d.state == "idle") ++idle;
            else ++gone;
            if (want != "all" && qs(d.state) != want) continue;

            const int row = table_->rowCount();
            table_->insertRow(row);
            auto set = [&](int col, const QString& text) {
                auto* item = new QTableWidgetItem(text);
                table_->setItem(row, col, item);
            };
            set(0, qs(d.state).toUpper());
            if (d.state == "active")
                table_->item(row, 0)->setForeground(QColor("#4ade80"));
            else if (d.state == "idle")
                table_->item(row, 0)->setForeground(QColor("#d29922"));
            else
                table_->item(row, 0)->setForeground(QColor("#8b93a7"));

            set(1, qs(d.ip));
            set(2, d.mac ? qs(*d.mac) : "-");
            set(3, d.vendor.empty() ? "-" : qs(d.vendor));
            set(4, qs(d.last_seen.substr(0, 19)));
            set(5, d.risk > 0 ? QString::number(d.risk) : "-");
            QString ports;
            for (size_t i = 0; i < d.open_ports.size(); ++i)
                ports += (i ? ", " : "") + QString::number(d.open_ports[i]);
            set(6, ports.isEmpty() ? "-" : ports);
            table_->item(row, 1)->setData(Qt::UserRole, qs(d.ip));
        }

        summary_->setText(QString("%1 devices - active %2, idle %3, gone %4")
                              .arg(devices_.size()).arg(active).arg(idle).arg(gone));
        updateButtons();
    }

    void updateButtons() {
        const bool elevated = is_elevated();
        const bool hasSel = !table_->selectedItems().isEmpty();
        const bool on = elevated && hasSel && !worker_;
        blockBtn_->setEnabled(on);
        closePortBtn_->setEnabled(on);
        unblockBtn_->setEnabled(on);

        const QString tip = !elevated
                                ? "Needs Administrator: firewall rules require elevation."
                                : (!hasSel ? "Select a device first." : QString());
        blockBtn_->setToolTip(tip);
        closePortBtn_->setToolTip(tip);
        unblockBtn_->setToolTip(tip);
    }

    QString selectedIp() const {
        auto rows = table_->selectionModel() ? table_->selectionModel()->selectedRows() : QModelIndexList();
        if (rows.isEmpty()) return {};
        auto* item = table_->item(rows.first().row(), 1);
        return item ? item->text() : QString();
    }

    void blockSelected() {
        const QString ip = selectedIp();
        if (ip.isEmpty()) return;
        const auto answer = QMessageBox::warning(
            this, "Confirm block",
            QString("Block ALL traffic between this machine and %1?\n\n"
                    "This does NOT remove the device from the network. It can still reach other\n"
                    "LAN devices. A reboot of that device clears its side.\n\n"
                    "The rule survives a reboot of this machine and can be removed with Unblock.")
                .arg(ip),
            QMessageBox::Ok | QMessageBox::Cancel);
        if (answer != QMessageBox::Ok) return;

        try {
            auto rule = Blocker{}.block(ip.toStdString(), {}, "both", "from GUI");
            const bool verified = Blocker{}.verify(rule);
            log(QString("blocked %1 - rule %2 - verified in firewall: %3")
                    .arg(ip, QString::fromStdString(rule.rule_name()), verified ? "yes" : "NO"));
            QMessageBox::information(this, "Blocked",
                                     QString("Blocked all traffic between this machine and %1.\n\n"
                                             "Windows confirms the rule exists: %2")
                                         .arg(ip, verified ? "yes" : "no"));
        } catch (const std::exception& e) {
            log("block failed: " + QString::fromUtf8(e.what()));
            QMessageBox::warning(this, "Cannot block", QString::fromUtf8(e.what()));
        }
    }

    void closePortSelected() {
        const QString ip = selectedIp();
        if (ip.isEmpty()) return;
        const bool ok = QMessageBox::question(
            this, "Confirm close port",
            QString("Make port 3389 on %1 unreachable from this machine?\n\n"
                    "This cannot close a program listening on another machine - what it does is\n"
                    "drop traffic to that port from here.")
                .arg(ip)) == QMessageBox::Yes;
        if (!ok) return;

        try {
            auto rule = Blocker{}.close_port(ip.toStdString(), 3389, "from GUI");
            const bool verified = Blocker{}.verify(rule);
            log(QString("closed port 3389 on %1 - verified: %2").arg(ip, verified ? "yes" : "NO"));
        } catch (const std::exception& e) {
            log("close port failed: " + QString::fromUtf8(e.what()));
            QMessageBox::warning(this, "Cannot close port", QString::fromUtf8(e.what()));
        }
    }

    void unblockSelected() {
        const QString ip = selectedIp();
        if (ip.isEmpty()) return;
        try {
            const int removed = Blocker{}.unblock(ip.toStdString());
            log(QString("unblocked %1: %2 rule(s) removed").arg(ip).arg(removed));
        } catch (const std::exception& e) {
            log("unblock failed: " + QString::fromUtf8(e.what()));
        }
    }

    void finishWorker() {
        if (!worker_) return;
        worker_->quit();
        worker_->wait(3000);
        worker_->deleteLater();
        worker_ = nullptr;
        scanBtn_->setEnabled(true);
        updateButtons();
    }

    void log(const QString& message) { logView_->appendPlainText(message); }

    std::optional<Interface> lan_;
    std::vector<Device> devices_;
    ScanWorker* worker_ = nullptr;

    QLabel* lanLabel_ = nullptr;
    QLabel* summary_ = nullptr;
    QLabel* privLabel_ = nullptr;
    QPushButton* scanBtn_ = nullptr;
    QPushButton* blockBtn_ = nullptr;
    QPushButton* closePortBtn_ = nullptr;
    QPushButton* unblockBtn_ = nullptr;
    QComboBox* filter_ = nullptr;
    QTableWidget* table_ = nullptr;
    QPlainTextEdit* logView_ = nullptr;
};

#include "main_gui.moc"

int main(int argc, char** argv) {
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    QApplication app(argc, argv);
    MainWindow window;
    window.show();
    return app.exec();
}

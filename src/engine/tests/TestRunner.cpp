#include "include/engine/tests/TestRunner.h"
#include <functional>

#include "include/api/RPC.h"
#include "include/configs/generate.h"
#include "include/configs/common/DnsTunnel.h"
#include "include/configs/outbounds/qwdtt.h"
#include "include/database/GroupsRepo.h"
#include "include/database/ProfilesRepo.h"
#include "include/engine/EnginePolicy.h"
#include "include/engine/EngineTr.h"
#include "include/engine/services/AssetUpdates.h"
#include "include/engine/services/ProfileService.h"
#include "include/engine/tests/TestObserver.h"
#include "include/global/Configs.hpp"
#include "include/global/CountryHelper.hpp"
#include "include/stats/traffic/TrafficStatsManager.hpp"

#include <QCoreApplication>
#include <QDateTime>
#include "include/global/RuText.h"
#include <QMutex>
#include <QSemaphore>
#include <QScopeGuard>
#include <QSet>
#include <QJsonDocument>
#include <QJsonObject>
#include <QThread>
#include <QThreadPool>

#include <algorithm>
#include <chrono>
#include <limits>
#include <utility>

namespace Engine {

namespace {
    constexpr int kTestRunnerBatchSize = 100;
    constexpr int kTestRunnerSpeedPollIntervalMs = 100;
    constexpr int kTestRunnerLatencyPollIntervalMs = 200;

    QList<int> testRunnerWithoutAutoSelectors(const QList<int>& profileIDs) {
        const auto selectors = Configs::dataManager->profilesRepo->GetProfileIdsByType("autoselector");
        if (selectors.isEmpty()) return profileIDs;
        const QSet<int> skip(selectors.begin(), selectors.end());
        QList<int> filtered;
        filtered.reserve(profileIDs.size());
        for (int id : profileIDs) {
            if (!skip.contains(id)) filtered << id;
        }
        return filtered;
    }

    bool testRunnerIsTestAborted(const QString& error) {
        return error.contains("test aborted") || error.contains("context canceled");
    }

    bool testRunnerUsesVkCalls(const QString& nativeConfig) {
        const auto backend = QJsonDocument::fromJson(nativeConfig.toUtf8()).object().value("backend").toString();
        return backend.isEmpty() || backend == "csqtt" || backend == "wdttplus" || backend == "freeturn" || backend == "mrtt";
    }

    // The core runs a native probe once its turn comes, with budgets of its own; Stop still ends it at once.
    constexpr int kTestRunnerNativeRpcSlackMs = 30 * 60 * 1000;

    bool testRunnerIsVpnProfile(const std::shared_ptr<Configs::Profile>& ent) {
        return ent != nullptr && (ent->type == "openvpn" || ent->type == "openconnect");
    }

    // Mirror the core's URLTestTimeout, TunnelStartupTimeout, TunnelHandshakeTimeout and normalizeConcurrency.
    constexpr int kTestRunnerCoreDefaultTimeoutMs = 5000;
    constexpr int kTestRunnerTunnelStartupMs = 5000;
    constexpr int kTestRunnerTunnelHandshakeMs = 10000;
    constexpr int kTestRunnerCoreMaxConcurrency = 100;
    constexpr int kTestRunnerRpcSlackMs = 30000;
    // The core's StallTimeout, for a whole batch.
    constexpr int kTestRunnerStallCheckMs = 15000;
    constexpr int kTestRunnerFinalMaskMinTimeoutMs = 10000;

    // Test/IPTest answer only once the whole batch is done, so the deadline covers its worst case.
    // startupAllowanceMs: what a DNS tunnel among the tags needs on top to come up. xray: the core gives each finalmask
    // route at least kTestRunnerFinalMaskMinTimeoutMs, and the deadline has to cover the slowest tag.
    int testRunnerBatchRpcTimeoutMs(qsizetype tagCount, int requestsPerTag, bool xray, int startupAllowanceMs = 0) {
        const auto& settings = Configs::dataManager->settingsRepo;
        int concurrency = settings->test_concurrent;
        if (concurrency <= 0 || concurrency >= 500) concurrency = kTestRunnerCoreMaxConcurrency;
        qint64 timeoutMs = settings->url_test_timeout_ms > 0 ? settings->url_test_timeout_ms : kTestRunnerCoreDefaultTimeoutMs;
        if (xray) timeoutMs = qMax<qint64>(timeoutMs, kTestRunnerFinalMaskMinTimeoutMs);
        const qint64 rounds = (qMax<qsizetype>(tagCount, 1) + concurrency - 1) / concurrency;
        const qint64 total = rounds * (kTestRunnerTunnelHandshakeMs + requestsPerTag * timeoutMs + kTestRunnerTunnelStartupMs + startupAllowanceMs) +
                             kTestRunnerRpcSlackMs;
        return static_cast<int>(qMin<qint64>(total, std::numeric_limits<int>::max()));
    }

    bool testRunnerUsesXray(const auto& target) {
        return !target.xrayConfig.isEmpty() || !target.xrayFullConfigs.isEmpty();
    }

    int testRunnerStartupAllowanceMs(const QMap<QString, int>& tag2entID, int entID) {
        int allowance = 0;
        const auto add = [&allowance](int id) {
            if (id >= 0) allowance = qMax(allowance, Configs::DnsTunnelStartupAllowanceMs(Configs::dataManager->profilesRepo->GetProfile(id)));
        };
        add(entID);
        for (const int id : tag2entID) add(id);
        return allowance;
    }

    constexpr int kTestRunnerServiceBatchSize = 25;
    constexpr int kTestRunnerServiceConcurrency = 4;
    constexpr int kTestRunnerServiceRequestTimeoutMs = 10000;
    constexpr qint64 kTestRunnerServiceRoundMs = 200000;
    constexpr qint64 kTestRunnerServiceSlackMs = 60000;

    int testRunnerServiceRpcTimeoutMs(qsizetype tagCount) {
        const qint64 rounds = (qMax<qsizetype>(tagCount, 1) + kTestRunnerServiceConcurrency - 1) / kTestRunnerServiceConcurrency;
        return static_cast<int>(qMin<qint64>(rounds * kTestRunnerServiceRoundMs + kTestRunnerServiceSlackMs, std::numeric_limits<int>::max()));
    }

    // A poll and the final reply can both carry a finished profile; whichever comes first applies it.
    class TestRunnerClaimedTags {
    public:
        bool claim(const QString& tag) {
            QMutexLocker locker(&mu_);
            if (tags_.contains(tag)) return false;
            tags_.insert(tag);
            return true;
        }

    private:
        QMutex mu_;
        QSet<QString> tags_;
    };

    int testRunnerResolveEntID(const QMap<QString, int>& tag2entID, const std::string& tag, int fallback) {
        if (tag2entID.isEmpty()) return fallback;
        return tag2entID.value(QString::fromStdString(tag), -1);
    }

    // Target is deduced, not named: access control applies to naming a private type.
    template <typename Req, typename Target>
    void testRunnerFillCommonTestReq(Req& req, const Target& target) {
        for (const auto& tag : target.outboundTags) req.outbound_tags.push_back(tag.toStdString());
        req.config = target.coreConfig.toStdString();
        if constexpr (requires { req.qwdtt_config; }) req.qwdtt_config = target.qwdttConfig.toStdString();
        req.use_default_outbound = target.useDefaultOutbound;
        req.xray_config = target.xrayConfig.toStdString();
        req.need_xray = !target.xrayConfig.isEmpty();
        req.xray_outbound_dns_strategy = target.xrayDnsStrategy.toStdString();
        for (const auto& xc : target.xrayFullConfigs) req.xray_full_configs.push_back(xc.toStdString());
    }

    // Stopping does not join: the poll may itself sit in a 30s RPC and must not stall the batch.
    class TestRunnerResultPoller {
    public:
        TestRunnerResultPoller(std::function<void()> tick, int intervalMs)
            : stop_(std::make_shared<std::atomic<bool>>(false)) {
            runOnNewThread([stop = stop_, tick = std::move(tick), intervalMs] {
                while (!stop->load()) {
                    QThread::msleep(intervalMs);
                    if (stop->load()) break;
                    tick();
                }
            });
        }

        ~TestRunnerResultPoller() { stop_->store(true); }

        TestRunnerResultPoller(const TestRunnerResultPoller&) = delete;
        TestRunnerResultPoller& operator=(const TestRunnerResultPoller&) = delete;

    private:
        std::shared_ptr<std::atomic<bool>> stop_;
    };

    constexpr int kTestRunnerPoolThreads = 10;

    class TestRunnerNullObserver final : public TestObserver {
    public:
        void testPanelSeeded(TestKind, int) override {}
        void testProgressed() override {}
        void testPanelsCleared() override {}
        void testViewChanged(bool) override {}
        void speedTestProgress(const QString&, const libcore::SpeedTestResult&) override {}
        void testedProfilesChanged(const QList<int>&) override {}
    };

    TestObserver* testRunnerNullObserver() {
        static TestRunnerNullObserver observer;
        return &observer;
    }
}

TestRunner::TestRunner(EnginePolicy* policy, TestObserver* observer, RunningSnapshot runningSnapshot)
    : policy_(policy),
      observer_(observer != nullptr ? observer : testRunnerNullObserver()),
      runningSnapshot_(std::move(runningSnapshot)) {
    pool_.setMaxThreadCount(kTestRunnerPoolThreads);
    nativeProbePool_.setMaxThreadCount(3);
    vkProbePool_.setMaxThreadCount(12);
}

int TestRunner::runningProfileId() const {
    const auto running = runningSnapshot_();
    return running ? running->id : -1;
}

bool TestRunner::isRunning() {
    return gate_.running();
}

void TestRunner::stop() {
    // Flag first, count second: a probe that read the old count either sees the flag or is refused by the core.
    gate_.stopRequested.store(true);
    const qint64 epoch = ++stopEpoch_;
    runOnNewThread([epoch] {
        bool ok = false;
        API::defaultClient->StopTests(&ok, epoch);
        if (!ok) MW_show_log(MainWindowTr::tr("Failed to stop tests"));
    });
}

QString TestRunner::contextName(int entID) const {
    if (entID != -1) {
        if (auto e = Configs::dataManager->profilesRepo->GetProfile(entID)) return e->outbound->DisplayTypeAndName();
    }
    return MainWindowTr::tr("a tested profile");
}

void TestRunner::applyUrlResult(const std::shared_ptr<Configs::Profile>& ent, const libcore::URLTestResp& res,
                                const QHash<QString, bool>* vpnConnected) {
    const auto error = QString::fromStdString(res.error.value());
    if (error.isEmpty()) {
        ent->SetLatency(res.stalled.value() ? Configs::kLatencyStalled : res.latency_ms.value());
        if (res.stalled.value()) {
            MW_show_log(MainWindowTr::tr("[%1] passed the test in %2 ms, but the connection froze while loading 32 KB")
                            .arg(ent->outbound->DisplayTypeAndName()).arg(res.latency_ms.value()));
        }
    } else if (testRunnerIsTestAborted(error) || gate_.stopRequested.load()) {
        // A probe a stop or a repeated press cut short failed only because of the stop.
        ent->SetLatency(0);
    } else if (error.startsWith("qWDTT test not started:")) {
        ent->SetLatency(error.contains("skipped:") ? 0 : -1);
        MW_show_log(MainWindowTr::tr("[%1] test error: %2").arg(ent->outbound->DisplayTypeAndName(), error));
    } else if (vpnConnected != nullptr && testRunnerIsVpnProfile(ent)
               && vpnConnected->value(QString::fromStdString(res.outbound_tag.value()), false)) {
        ent->SetLatency(Configs::kLatencyConnectOnly);
    } else {
        ent->SetLatency(-1);
        MW_show_log(MainWindowTr::tr("[%1] test error: %2").arg(ent->outbound->DisplayTypeAndName(), error));
    }
    Configs::dataManager->profilesRepo->Save(ent);
    Configs::RepositionLater(QList{ent}, Configs::SortInput::TestResult);
    runOnUiThread([this, id = ent->id] { clearTestState({id}); });
}

void TestRunner::clearTestState(const QList<int>& ids) {
    QList<int> done;
    for (int id : ids) if (!restarting_.contains(id)) done << id;
    observer_->testStateChanged(done, 0);
}

void TestRunner::applyIpResult(const std::shared_ptr<Configs::Profile>& ent, const libcore::IPTestRes& res) {
    const auto error = QString::fromStdString(res.error.value());
    if (error.isEmpty()) {
        ent->ip_out = QString::fromStdString(res.ip.value());
        ent->test_country = QString::fromStdString(res.country_code.value());
    } else {
        if (!testRunnerIsTestAborted(error)) {
            MW_show_log(MainWindowTr::tr("[%1] IP test error: %2").arg(ent->outbound->DisplayTypeAndName(), error));
        }
        ent->ip_out.clear();
        ent->test_country.clear();
    }
    Configs::dataManager->profilesRepo->Save(ent);
    runOnUiThread([this, id = ent->id] { observer_->testStateChanged({id}, -4); });
}

// The core buffers each finished result of a shared test box; show it as soon as it arrives.
void TestRunner::pollUrlStream(const ResultHook& onResult) {
    bool ok = false;
    const auto resp = API::defaultClient->QueryURLTest(&ok);
    if (!ok) return;
    QList<int> updated;
    for (const auto& res : resp.results) {
        const auto tag = QString::fromStdString(res.outbound_tag.value());
        int entid = -1;
        {
            QMutexLocker lock(&streamMu_);
            // A tag no running probe owns is a leftover of an aborted one.
            if (!streamTags_.contains(tag) || streamed_.contains(tag)) continue;
            entid = streamTags_.value(tag);
            streamed_.insert(tag);
        }
        auto ent = Configs::dataManager->profilesRepo->GetProfile(entid);
        if (ent == nullptr) continue;
        applyUrlResult(ent, res);
        if (onResult) onResult(ent);
        observer_->testProgressed();
        updated << entid;
    }
    if (updated.isEmpty()) return;
    observer_->testViewChanged(true);
    runOnUiThread([=, this] { observer_->testedProfilesChanged(updated); });
}

void TestRunner::runUrlProbe(const Target& target) {
    const qint64 epoch = stopEpoch_.load();
    if (gate_.stopRequested.load()) {
        MW_show_log(MainWindowTr::tr("Profile test aborted"));
        return;
    }

    libcore::TestReq req;
    testRunnerFillCommonTestReq(req, target);
    req.test_current = target.testCurrent;
    req.url = Configs::dataManager->settingsRepo->test_latency_url.toStdString();
    req.max_concurrency = Configs::dataManager->settingsRepo->test_concurrent;
    const auto *settings = Configs::dataManager->settingsRepo.get();
    const bool relay = !target.qwdttConfig.isEmpty();
    req.test_timeout_ms = relay ? std::clamp(settings->relay_test_timeout_ms, 100, 60000) : settings->url_test_timeout_ms;
    req.stop_epoch = epoch;
    // A relay's handshake test carries no data, and a tunnel through a call is no place for extra load.
    req.check_stall = !relay && settings->url_test_check_stall;

    // The test box dies with the RPC, so the verdict has to be asked for up front.
    for (auto it = target.tag2entID.cbegin(); it != target.tag2entID.cend(); ++it) {
        if (testRunnerIsVpnProfile(Configs::dataManager->profilesRepo->GetProfile(it.value()))) {
            req.vpn_endpoint_tags.push_back(it.key().toStdString());
        }
    }

    bool rpcOK = false;
    QString coreError;
    libcore::TestResp result;
    // Only a shared box streams: a single-profile target reports under the ambiguous "proxy" tag.
    const bool streaming = target.qwdttConfig.isEmpty() && target.outboundTags.size() > 1;
    if (streaming) {
        QMutexLocker lock(&streamMu_);
        for (auto it = target.tag2entID.cbegin(); it != target.tag2entID.cend(); ++it) streamTags_.insert(it.key(), it.value());
    }
    {
        std::unique_ptr<TestRunnerResultPoller> poller;
        if (streaming) poller = std::make_unique<TestRunnerResultPoller>([this, onResult = target.onResult] { pollUrlStream(onResult); }, kTestRunnerLatencyPollIntervalMs);
        // A relay probe may wait for its subscription's turn and sign in to VK before the measured round trip;
        // the core bounds each phase itself and StopTest ends it, so the RPC only guards against a lost core.
        const auto rpcTimeout = relay ? std::clamp(settings->relay_test_timeout_ms, 100, 60000) + kTestRunnerNativeRpcSlackMs
            : testRunnerBatchRpcTimeoutMs(target.outboundTags.size(), 3, testRunnerUsesXray(target), testRunnerStartupAllowanceMs(target.tag2entID, target.entID)) +
                  (req.check_stall.value() ? kTestRunnerStallCheckMs : 0);
        result = API::defaultClient->Test(&rpcOK, req, &coreError, rpcTimeout);
    }
    // What the stream already showed; a late poll tick finds the tags gone and drops its copy.
    QSet<QString> shown;
    if (streaming) {
        QMutexLocker lock(&streamMu_);
        for (auto it = target.tag2entID.cbegin(); it != target.tag2entID.cend(); ++it) {
            streamTags_.remove(it.key());
            if (streamed_.remove(it.key())) shown.insert(it.key());
        }
    }

    if (!rpcOK || result.results.empty()) {
        if (!rpcOK) AssetUpdates::HandleXrayGeoError(policy_, coreError, contextName(target.entID), interactive_.load());
        const auto error = gate_.stopRequested.load() ? QStringLiteral("test aborted") :
            (coreError.isEmpty() ? QStringLiteral("HTTP test returned no result or exceeded its deadline") : coreError);
        QList<int> updated;
        for (auto it = target.tag2entID.cbegin(); it != target.tag2entID.cend(); ++it) {
            // The tester failed, not the server: shown as an error, never counted for removal.
            if (target.localFailures) target.localFailures->add(it.value());
            if (auto ent = Configs::dataManager->profilesRepo->GetProfile(it.value())) {
                libcore::URLTestResp failed;
                failed.outbound_tag = it.key().toStdString(); failed.latency_ms = 0;
                failed.error = error.toStdString();
                applyUrlResult(ent, failed);
                if (target.onResult) target.onResult(ent);
                observer_->testProgressed();
                updated.append(ent->id);
            }
        }
        if (!updated.isEmpty()) runOnUiThread([this, updated] { observer_->testedProfilesChanged(updated); });
        return;
    }

    QHash<QString, bool> vpnConnected;
    for (const auto& st : result.vpn_status) {
        vpnConnected.insert(QString::fromStdString(st.tag.value()), st.connected.value());
    }

    for (const auto& res : result.results) {
        const int entid = testRunnerResolveEntID(target.tag2entID, res.outbound_tag.value(), target.entID);
        if (entid == -1) {
            MW_show_log(MainWindowTr::tr("Something is very wrong, the subject ent cannot be found!"));
            continue;
        }
        auto ent = Configs::dataManager->profilesRepo->GetProfile(entid);
        if (ent == nullptr) {
            MW_show_log(MainWindowTr::tr("Profile manager data is corrupted, try again."));
            continue;
        }
        const auto tag = QString::fromStdString(res.outbound_tag.value());
        if (shown.contains(tag)) {
            // Already counted; only a VPN endpoint's connect-only verdict or a freeze under load can still change it.
            if (res.stalled.value() || (!res.error.value().empty() && testRunnerIsVpnProfile(ent))) {
                applyUrlResult(ent, res, &vpnConnected);
                if (target.onResult) target.onResult(ent);
                runOnUiThread([this, entid] { observer_->testedProfilesChanged({entid}); });
            }
            continue;
        }
        applyUrlResult(ent, res, &vpnConnected);
        if (target.onResult) target.onResult(ent);
        {
            observer_->testProgressed();
            observer_->testViewChanged(true);
            runOnUiThread([this, entid] { observer_->testedProfilesChanged({entid}); });
        }
    }
}

void TestRunner::runIpProbe(const Target& target) {
    const qint64 epoch = stopEpoch_.load();
    if (gate_.stopRequested.load()) {
        MW_show_log(MainWindowTr::tr("Profile test aborted"));
        return;
    }

    libcore::IPTestRequest req;
    testRunnerFillCommonTestReq(req, target);
    req.test_current = target.testCurrent;
    req.max_concurrency = Configs::dataManager->settingsRepo->test_concurrent;
    req.test_timeout_ms = Configs::dataManager->settingsRepo->url_test_timeout_ms;
    req.stop_epoch = epoch;
    req.provider = Configs::dataManager->settingsRepo->exit_lookup_provider.toStdString();

    bool rpcOK = false;
    QString coreError;
    libcore::IPTestResp result;
    {
        result = API::defaultClient->IPTest(&rpcOK, req, &coreError,
                                            testRunnerBatchRpcTimeoutMs(target.outboundTags.size(), 1, testRunnerUsesXray(target),
                                                                        testRunnerStartupAllowanceMs(target.tag2entID, target.entID)) +
                                            (target.qwdttConfig.isEmpty() ? 0 : kTestRunnerNativeRpcSlackMs));
    }

    if (!rpcOK || result.results.empty()) {
        if (!rpcOK) AssetUpdates::HandleXrayGeoError(policy_, coreError, contextName(target.entID), interactive_.load());
        return;
    }

    for (const auto& res : result.results) {
        const int entid = testRunnerResolveEntID(target.tag2entID, res.outbound_tag.value(), target.entID);
        if (entid == -1) {
            MW_show_log(MainWindowTr::tr("Something is very wrong, the subject ent cannot be found!"));
            continue;
        }
        auto ent = Configs::dataManager->profilesRepo->GetProfile(entid);
        if (ent == nullptr) {
            MW_show_log(MainWindowTr::tr("Profile manager data is corrupted, try again."));
            continue;
        }
        applyIpResult(ent, res);
        {
            observer_->testProgressed();
            observer_->testViewChanged(true);
            runOnUiThread([this, entid] { observer_->testedProfilesChanged({entid}); });
        }
    }
}

bool TestRunner::runUrlTests(const QList<int>& profileIDs, const std::function<void()>& onFinished, bool interactive,
                             const ResultHook& onResult) {
    return runLatencyGroup(LatencyKind::Url, profileIDs, onFinished, false, interactive, onResult);
}

void TestRunner::queueUrlTests(const QList<int>& profileIDs, const std::function<void()>& onFinished, bool interactive,
                               const std::function<void(const QList<int>&)>& onVerdict) {
    runOnNewThread([=, this] { runLatencyGroup(LatencyKind::Url, profileIDs, onFinished, true, interactive, {}, onVerdict); });
}

bool TestRunner::runIpTests(const QList<int>& profileIDs, const std::function<void()>& onFinished, bool interactive) {
    return runLatencyGroup(LatencyKind::Ip, profileIDs, onFinished, false, interactive);
}

void TestRunner::queueIpTests(const QList<int>& profileIDs, const std::function<void()>& onFinished, bool interactive) {
    runOnNewThread([=, this] { runLatencyGroup(LatencyKind::Ip, profileIDs, onFinished, true, interactive); });
}

void TestRunner::applyServiceResult(const std::shared_ptr<Configs::Profile>& ent, const libcore::ServiceTestResult& res,
                                    const QList<ServiceChecks::Category>& categories) {
    const auto error = QString::fromStdString(res.error.value());
    // An aborted check says nothing about the profile, so its previous one stays.
    if (testRunnerIsTestAborted(error)) return;
    if (!error.isEmpty()) {
        MW_show_log(MainWindowTr::tr("[%1] service check error: %2").arg(ent->outbound->DisplayTypeAndName(), error));
    }
    ent->service_checks = ServiceChecks::ResultJson(res, categories, QDateTime::currentSecsSinceEpoch());
    Configs::dataManager->profilesRepo->Save(ent);
}

void TestRunner::runServiceProbe(const Target& target, const std::shared_ptr<const ServiceChecks::Definitions>& definitions,
                                 const QStringList& only) {
    if (gate_.stopRequested.load()) {
        MW_show_log(MainWindowTr::tr("Profile test aborted"));
        return;
    }

    libcore::ServiceTestRequest req;
    testRunnerFillCommonTestReq(req, target);
    req.max_concurrency = kTestRunnerServiceConcurrency;
    req.test_timeout_ms = kTestRunnerServiceRequestTimeoutMs;
    req.checks = definitions->text.toStdString();
    for (const auto& id : only) req.only.push_back(id.toStdString());
    // The compound test needs the chosen services alone, not the address details.
    req.skip_ip_info = !only.isEmpty();
    req.test_current = target.testCurrent;

    const auto claimed = std::make_shared<TestRunnerClaimedTags>();
    bool rpcOK = false;
    QString coreError;
    libcore::ServiceTestResponse result;
    {
        TestRunnerResultPoller poller([this, gen = sessionGen_.load(), tag2entID = target.tag2entID, definitions, claimed] {
            if (staleGen(gen)) return;
            bool ok = false;
            const auto resp = API::defaultClient->QueryServiceTest(&ok);
            if (staleGen(gen)) return;
            if (!ok || resp.results.empty()) return;

            QList<int> updated;
            for (const auto& res : resp.results) {
                const int entid = testRunnerResolveEntID(tag2entID, res.outbound_tag.value(), -1);
                if (entid == -1) continue;
                auto ent = Configs::dataManager->profilesRepo->GetProfile(entid);
                if (ent == nullptr || !claimed->claim(QString::fromStdString(res.outbound_tag.value()))) continue;
                observer_->testProgressed();
                observer_->testViewChanged(false);
                applyServiceResult(ent, res, definitions->categories);
                updated << entid;
            }
            if (updated.isEmpty()) return;
            observer_->testViewChanged(true);
            runOnUiThread([=, this] { observer_->testedProfilesChanged(updated); });
        }, kTestRunnerLatencyPollIntervalMs);

        // A native bridge may take minutes to start (a captcha, a slow TURN), as SpeedTest allows it.
        const int timeoutMs = testRunnerServiceRpcTimeoutMs(target.outboundTags.size()) + (target.qwdttConfig.isEmpty() ? 0 : 330000);
        result = API::defaultClient->ServiceTest(&rpcOK, req, &coreError, timeoutMs);
    }

    if (!rpcOK) {
        if (testRunnerIsTestAborted(coreError)) return;
        if (!AssetUpdates::HandleXrayGeoError(policy_, coreError, contextName(target.entID), interactive_.load())) {
            MW_show_log(MainWindowTr::tr("Service check failed: %1")
                            .arg(coreError.isEmpty() ? MainWindowTr::tr("The core did not answer the test") : coreError));
        }
        return;
    }

    // The live instance changed under the check, so its answers may describe another exit.
    if (target.testCurrent && runningProfileId() != target.entID) return;
    for (const auto& res : result.results) {
        const int entid = testRunnerResolveEntID(target.tag2entID, res.outbound_tag.value(), target.entID);
        if (entid == -1) {
            MW_show_log(MainWindowTr::tr("Something is very wrong, the subject ent cannot be found!"));
            continue;
        }
        auto ent = Configs::dataManager->profilesRepo->GetProfile(entid);
        if (ent == nullptr) {
            MW_show_log(MainWindowTr::tr("Profile manager data is corrupted, try again."));
            continue;
        }
        if (!claimed->claim(QString::fromStdString(res.outbound_tag.value()))) continue;
        observer_->testProgressed();
        applyServiceResult(ent, res, definitions->categories);
    }
}

bool TestRunner::runServiceChecks(const QList<int>& requestedIDs, const std::function<void()>& onFinished, bool interactive) {
    return runServiceSession(requestedIDs, false, onFinished, interactive);
}

bool TestRunner::runCurrentServiceCheck(const std::function<void()>& onFinished, bool interactive) {
    const auto running = runningSnapshot_();
    if (running == nullptr) {
        if (onFinished) onFinished();
        return false;
    }
    return runServiceSession({running->id}, true, onFinished, interactive);
}

// Holds the exclusive session as a speed test does: its requests must not share the core with latency probes.
bool TestRunner::runServiceSession(const QList<int>& requestedIDs, bool testCurrent, const std::function<void()>& onFinished,
                                   bool interactive, const QStringList& only) {
    const auto finish = [onFinished] { if (onFinished) onFinished(); };
    const auto profileIDs = testRunnerWithoutAutoSelectors(requestedIDs);
    if (profileIDs.isEmpty()) {
        finish();
        return false;
    }
    // The menus ask first; this also holds for API callers. A few chosen services are light enough for any number.
    if (only.isEmpty() && profileIDs.size() > kMaxServiceCheckProfiles) {
        MW_show_log(MainWindowTr::tr("A service check can test up to 100 profiles at a time. Select fewer profiles."));
        finish();
        return false;
    }
    if (!gate_.beginSpeed()) {
        const auto text = MainWindowTr::tr("The last test did not finish completely, please wait. If it persists, please restart the program.");
        if (interactive && QThread::currentThread() == QCoreApplication::instance()->thread()) policy_->testSessionBusy(text);
        else MW_show_log(text);
        finish();
        return false;
    }
    sessionGen_.fetch_add(1);
    interactive_.store(interactive);

    runOnNewThread([this, profileIDs, testCurrent, finish, only] {
        runOnUiThread([this, profileIDs] { observer_->testStateChanged(profileIDs, 3); });
        observer_->testPanelSeeded(TestKind::Service, profileIDs.size());
        observer_->testViewChanged(true);

        const auto definitions = std::make_shared<const ServiceChecks::Definitions>(ServiceChecks::Prepare());
        if (!definitions->error.isEmpty()) MW_show_log(MainWindowTr::tr("Service check failed: %1").arg(definitions->error));

        if (testCurrent && definitions->error.isEmpty()) {
            Target target;
            target.testCurrent = true;
            target.entID = profileIDs.first();
            runServiceProbe(target, definitions, only);
            runOnUiThread([=, this] { observer_->testedProfilesChanged(profileIDs); });
        }
        // A batch that cannot be built as a whole is checked one profile at a time, so one broken profile does not
        // leave the other 24 without a result; a profile that still fails is named in the log.
        std::function<void(const QList<int>&)> checkBatch;
        checkBatch = [&](const QList<int>& ids) {
            if (gate_.stopRequested.load()) return;
            sessionGen_.fetch_add(1);
            const auto buildObject = Configs::BuildTestConfig(Configs::dataManager->profilesRepo->GetProfileBatch(ids));
            if (!buildObject->error.isEmpty()) {
                if (ids.size() > 1) {
                    MW_show_log(MainWindowTr::tr("Failed to build test config for batch: ") + buildObject->error);
                    for (const int id : ids) checkBatch({id});
                    return;
                }
                const auto profile = Configs::dataManager->profilesRepo->GetProfile(ids.first());
                MW_show_log(QStringLiteral("[%1] ").arg(profile ? profile->outbound->DisplayTypeAndName() : QString::number(ids.first()))
                            + MainWindowTr::tr("Failed to build test config: ") + buildObject->error);
                runOnUiThread([=, this] { observer_->testedProfilesChanged(ids); });
                return;
            }
            const int testCount = buildObject->fullConfigs.size() + (buildObject->outboundTags.empty() ? 0 : 1);
            if (testCount == 0) return;

            QSemaphore batchDone;
            const auto probe = [this, &definitions, &batchDone, &only](const Target& target) {
                pool_.start([this, target, definitions, &batchDone, only] {
                    const QSemaphoreReleaser releaser(batchDone);
                    runServiceProbe(target, definitions, only);
                });
            };
            for (const auto& entID : buildObject->fullConfigs.keys()) {
                Target target;
                target.coreConfig = buildObject->fullConfigs[entID];
                // A native transport's SOCKS bridge is started for the check, as for the IP and URL tests.
                target.qwdttConfig = buildObject->qwdttConfigs.value(entID);
                target.useDefaultOutbound = true;
                target.entID = entID;
                probe(target);
            }
            if (!buildObject->outboundTags.empty()) {
                Target target;
                target.coreConfig = QJsonObject2QString(buildObject->coreConfig, false);
                target.xrayConfig = buildObject->isXrayNeeded ? QJsonObject2QString(buildObject->xrayConfig, false) : "";
                target.xrayFullConfigs = buildObject->xrayFullConfigs;
                target.outboundTags = buildObject->outboundTags;
                target.tag2entID = buildObject->tag2entID;
                target.xrayDnsStrategy = buildObject->xrayDnsStrategy;
                probe(target);
            }
            batchDone.acquire(testCount);
            runOnUiThread([=, this] { observer_->testedProfilesChanged(ids); });
        };
        for (int i = 0; !testCurrent && definitions->error.isEmpty() && i < profileIDs.length(); i += kTestRunnerServiceBatchSize) {
            if (gate_.stopRequested.load()) break;
            checkBatch(profileIDs.mid(i, kTestRunnerServiceBatchSize));
        }

        observer_->testPanelsCleared();
        observer_->testViewChanged(true);
        runOnUiThread([this, profileIDs] { observer_->testStateChanged(profileIDs, 0); });
        gate_.finishSpeed();
        finish();
        if (definitions->error.isEmpty()) MW_show_log(MainWindowTr::tr("Service check finished!"));
    });
    return true;
}

bool TestRunner::runChainStepTest(const QList<int>& hops, int gid, const std::function<void(const ChainStepReport&)>& onDone) {
    if (!gate_.beginSpeed()) return false;
    sessionGen_.fetch_add(1);
    interactive_.store(true);

    runOnNewThread([this, hops, gid, onDone] {
        ChainStepReport report;
        const auto build = Configs::BuildChainStepTestConfig(hops, gid);
        report.invalidHops = build.invalidHops;
        report.hasLanding = build.hasLanding;
        if (!build.error.isEmpty()) {
            report.error = build.error;
        } else if (build.build != nullptr && !build.build->outboundTags.isEmpty()) {
            Target target;
            target.coreConfig = QJsonObject2QString(build.build->coreConfig, false);
            target.xrayConfig = build.build->isXrayNeeded ? QJsonObject2QString(build.build->xrayConfig, false) : "";
            target.xrayFullConfigs = build.build->xrayFullConfigs;
            target.outboundTags = build.build->outboundTags;
            target.xrayDnsStrategy = build.build->xrayDnsStrategy;

            libcore::TestReq req;
            testRunnerFillCommonTestReq(req, target);
            req.url = Configs::dataManager->settingsRepo->test_latency_url.toStdString();
            req.max_concurrency = Configs::dataManager->settingsRepo->test_concurrent;
            req.test_timeout_ms = Configs::dataManager->settingsRepo->url_test_timeout_ms;
            req.stop_epoch = stopEpoch_.load();
            for (const auto& tag : build.vpnEndpointTags) req.vpn_endpoint_tags.push_back(tag.toStdString());

            int allowance = 0;
            for (const int id : hops) {
                allowance = qMax(allowance, Configs::DnsTunnelStartupAllowanceMs(Configs::dataManager->profilesRepo->GetProfile(id)));
            }
            bool rpcOK = false;
            QString coreError;
            const auto result = API::defaultClient->Test(&rpcOK, req, &coreError,
                                                         testRunnerBatchRpcTimeoutMs(target.outboundTags.size(), 2, testRunnerUsesXray(target), allowance));
            // Test also queues every result for QueryURLTest; drain them so a later run's poller never sees these tags.
            bool drained = false;
            API::defaultClient->QueryURLTest(&drained);

            if (!rpcOK) {
                report.error = coreError.isEmpty() ? MainWindowTr::tr("The core did not answer the test") : coreError;
            } else {
                QHash<QString, bool> vpnConnected;
                for (const auto& st : result.vpn_status) vpnConnected.insert(QString::fromStdString(st.tag.value()), st.connected.value());
                for (const auto& res : result.results) {
                    const auto tag = QString::fromStdString(res.outbound_tag.value());
                    if (!build.tag2probe.contains(tag)) continue;
                    const auto probe = build.tag2probe.value(tag);
                    ChainStepResult step{probe.hop, probe.alone};
                    const auto error = QString::fromStdString(res.error.value());
                    if (error.isEmpty()) {
                        step.latency = res.latency_ms.value();
                    } else if (testRunnerIsTestAborted(error)) {
                        report.aborted = true;
                        continue;
                    } else if (vpnConnected.value(tag, false)) {
                        step.latency = Configs::kLatencyConnectOnly;
                    } else {
                        step.latency = -1;
                        step.error = error;
                    }
                    report.results << step;
                }
            }
        }
        gate_.finishSpeed();
        if (onDone) onDone(report);
    });
    return true;
}

bool TestRunner::runLatencyGroup(LatencyKind kind, const QList<int>& requestedIDs,
                                 const std::function<void()>& onFinished, bool waitForSession, bool interactive,
                                 const ResultHook& onResult, const std::function<void(const QList<int>&)>& onVerdict) {
    const bool isUrl = kind == LatencyKind::Url;
    const auto panelKind = isUrl ? TestKind::Latency : TestKind::Ip;
    // Must fire on every exit path — a caller may be blocked on it.
    const auto finish = [onFinished] { if (onFinished) onFinished(); };

    auto profileIDs = testRunnerWithoutAutoSelectors(requestedIDs);
    if (profileIDs.isEmpty()) { finish(); return false; }
    if (isUrl && interactive && !waitForSession) {
        QList<int> restart;
        {
            QMutexLocker lock(&urlMu_);
            if (std::any_of(profileIDs.begin(), profileIDs.end(), [this](int id) { return urlIds_.contains(id); })) {
                restart = profileIDs;
                for (int id : urlIds_) if (!restart.contains(id)) restart << id;
            }
        }
        if (!restart.isEmpty()) {
            // Pressing ping again restarts it: the running sweeps stop and their profiles start over at once.
            runOnUiThread([this, restart] {
                restarting_.unite(QSet<int>(restart.begin(), restart.end()));
                observer_->testRestarting(restart);
            });
            stop();
            queueUrlTests(restart, onFinished);
            return true;
        }
    }
    const auto started = gate_.beginLatency(profileIDs, waitForSession);
    if (started != TestSessionGate::Start::Started) {
        if (started == TestSessionGate::Start::Busy) {
            const auto text = MainWindowTr::tr("The last test did not finish completely, please wait. If it persists, please restart the program.");
            if (interactive && QThread::currentThread() == QCoreApplication::instance()->thread()) policy_->testSessionBusy(text);
            else MW_show_log(text);
        }
        finish();
        return false;
    }

    interactive_.store(interactive);
    if (isUrl) {
        QMutexLocker lock(&urlMu_);
        urlIds_.unite(QSet<int>(profileIDs.begin(), profileIDs.end()));
    }
    if (isUrl) runOnUiThread([this, profileIDs] {
        for (int id : profileIDs) restarting_.remove(id);
        observer_->testStateChanged(profileIDs, 1);
    });
    else runOnUiThread([this, profileIDs] { observer_->testStateChanged(profileIDs, 4); });

    runOnNewThread([this, profileIDs, panelKind, isUrl, finish, onResult, waitForSession, onVerdict]() {
        observer_->testPanelSeeded(panelKind, profileIDs.size());
        observer_->testViewChanged(true);

        // URL probes and native transports release results independently; only sweep completion joins them.
        QSemaphore nativeDone, urlDone;
        int nativeCount = 0;
        int urlCount = 0;
        using Slice = QList<std::shared_ptr<Configs::Profile>>;
        // Returns true only for a half of a failed IP-test batch that failed with its parent's error, see splitFailedBuild.
        std::function<bool(const Slice&, const QList<int>&, const QString&)> runBatch;
        std::function<void(const Slice&, const QString&)> splitFailedBuild;
        // Profiles this run could not test for a local reason: never removed as unavailable (only network results are).
        QSet<int> untested;
        // Probes that failed in the tester itself (RPC error, no result) report here from the pool threads.
        const auto localFailures = std::make_shared<LocalFailures>();
        // One final status per profile that a build left without a probe: its reason, the counter, the table row.
        const auto finishWithoutProbe = [this, isUrl](const std::shared_ptr<Configs::Profile>& profile, const QString& reason) {
            // The build already logged the reason with the profile's name.
            if (gate_.stopRequested.load()) return;
            if (!isUrl) {
                // The old address must not look like this run's result.
                libcore::IPTestRes failure;
                failure.error = reason.toStdString();
                applyIpResult(profile, failure);
            }
            observer_->testProgressed();
            const auto id = profile->id;
            runOnUiThread([this, id] { observer_->testedProfilesChanged({id}); clearTestState({id}); });
        };
        runBatch = [this, isUrl, &nativeDone, &nativeCount, &urlDone, &urlCount, &onResult, &splitFailedBuild, &untested, localFailures, finishWithoutProbe](const Slice& profileSlice, const QList<int>& ids, const QString& parentError) -> bool {
            const auto buildStarted = std::chrono::steady_clock::now();
            auto buildObject = isUrl ? Configs::BuildUrlTestConfig(profileSlice.first()) : Configs::BuildTestConfig(profileSlice);
            untested.unite(buildObject->untested);
            if (!buildObject->error.isEmpty() && profileSlice.size() == 1) untested.insert(profileSlice.first()->id);
            if (isUrl) {
                const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - buildStarted);
                if (elapsed.count() >= 1000) MW_show_log(QStringLiteral("[URL test] Prepared profile %1 in %2 ms")
                                .arg(ids.first()).arg(static_cast<qint64>(elapsed.count())));
            }
            if (!buildObject->error.isEmpty()) {
                if (profileSlice.size() > 1) MW_show_log(MainWindowTr::tr("Failed to build test config for batch: ") + buildObject->error);
                else MW_show_log(QStringLiteral("[%1] ").arg(profileSlice.first()->outbound->DisplayTypeAndName())
                                 + MainWindowTr::tr("Failed to build test config: ") + buildObject->error);
                // A profile of an IP test that cannot be built gets its error in the table, as a URL test's does.
                if (!isUrl && profileSlice.size() == 1 && !gate_.stopRequested.load()) {
                    const auto &profile = profileSlice.first();
                    libcore::IPTestRes failure;
                    failure.error = buildObject->error.toStdString();
                    applyIpResult(profile, failure);
                    observer_->testProgressed();
                    const auto id = profile->id;
                    runOnUiThread([this, id] { observer_->testedProfilesChanged({id}); });
                }
                if (isUrl && !gate_.stopRequested.load()) {
                    const auto &profile = profileSlice.first();
                    libcore::URLTestResp failure;
                    failure.latency_ms = 0;
                    failure.error = buildObject->error.toStdString();
                    applyUrlResult(profile, failure);
                    if (onResult) onResult(profile);
                    observer_->testProgressed();
                    const auto id = profile->id;
                    runOnUiThread([this, id] { observer_->testedProfilesChanged({id}); });
                }
                // An IP test builds many profiles in one config: one that cannot be built must not fail the rest.
                if (!isUrl && profileSlice.size() > 1 && !gate_.stopRequested.load()) {
                    if (buildObject->error == parentError) return true;
                    splitFailedBuild(profileSlice, buildObject->error);
                }
                return false;
            }

            // A profile the build left out for a local reason (no client, invalid, prepare failed) ends here once.
            {
                QSet<int> probed(buildObject->tag2entID.begin(), buildObject->tag2entID.end());
                for (const auto id : buildObject->fullConfigs.keys()) probed.insert(id);
                for (const auto &profile : profileSlice) {
                    if (probed.contains(profile->id) || !buildObject->untested.contains(profile->id)) continue;
                    finishWithoutProbe(profile, buildObject->skipReasons.value(profile->id, MainWindowTr::tr("the profile could not be prepared for the test")));
                }
            }
            if (isUrl && buildObject->fullConfigs.isEmpty() && buildObject->outboundTags.isEmpty()) {
                const auto id = profileSlice.first()->id;
                runOnUiThread([this, id] { observer_->testedProfilesChanged({id}); clearTestState({id}); });
                return false;
            }
            QSemaphore batchDone;
            int testCount = 0;
            const auto probe = [this, isUrl, &batchDone, &testCount, &nativeDone, &nativeCount, &urlDone, &urlCount](const Target& target) {
                const bool native = !target.qwdttConfig.isEmpty();
                auto *pool = !native ? &pool_ : testRunnerUsesVkCalls(target.qwdttConfig) ? &vkProbePool_ : &nativeProbePool_;
                auto *done = native ? &nativeDone : isUrl ? &urlDone : &batchDone;
                ++(native ? nativeCount : isUrl ? urlCount : testCount);
                const int limit = Configs::dataManager->settingsRepo->test_concurrent;
                pool->start([this, isUrl, target, done, limit] {
                    const QSemaphoreReleaser releaser(*done);
                    // One budget across subscriptions and all three transport pools.
                    {
                        QMutexLocker lock(&probeMu_);
                        while (limit > 0 && activeProbes_ >= limit && !gate_.stopRequested.load())
                            probeAvailable_.wait(&probeMu_, 200);
                        if (gate_.stopRequested.load()) return;
                        ++activeProbes_;
                    }
                    const auto releaseSlot = qScopeGuard([this] {
                        QMutexLocker lock(&probeMu_);
                        --activeProbes_;
                        probeAvailable_.wakeOne();
                    });
                    if (isUrl) runUrlProbe(target);
                    else runIpProbe(target);
                });
            };

            QList<Target> individualTargets;
            for (const auto& entID : buildObject->fullConfigs.keys()) {
                Target target;
                target.coreConfig = buildObject->fullConfigs[entID];
                target.useDefaultOutbound = true;
                target.entID = entID;
                target.onResult = onResult;
                target.localFailures = localFailures;
                target.qwdttConfig = buildObject->qwdttConfigs.value(entID);
                if (isUrl && !target.qwdttConfig.isEmpty()) {
                    auto config = QJsonDocument::fromJson(target.qwdttConfig.toUtf8()).object();
                    // qWDTT is pinged by one TURN/DTLS handshake with the server's DTLS port, also in RAW mode.
                    const auto profile = Configs::dataManager->profilesRepo->GetProfile(entID);
                    if (profile && profile->type == "qwdtt") {
                        if (const auto native = std::dynamic_pointer_cast<Configs::qwdtt>(profile->outbound)) {
                            config = QJsonDocument::fromJson(native->NativePingConfig(target.qwdttConfig).toUtf8()).object();
                        }
                    }
                    // URL checks keep automatic captcha retries, without blocking the batch on a manual window.
                    config.insert("interactive_captcha", false);
                    config.insert("latency_probe", true);
                    target.qwdttConfig = QString::fromUtf8(QJsonDocument(config).toJson(QJsonDocument::Compact));
                }
                target.testCurrent = !target.qwdttConfig.isEmpty() && runningProfileId() == entID;
                individualTargets.append(target);
            }
            if (!buildObject->outboundTags.empty()) {
                Target target;
                target.coreConfig = QJsonObject2QString(buildObject->coreConfig, false);
                target.xrayConfig = buildObject->isXrayNeeded ? QJsonObject2QString(buildObject->xrayConfig, false) : "";
                target.xrayFullConfigs = buildObject->xrayFullConfigs;
                target.outboundTags = buildObject->outboundTags;
                target.tag2entID = buildObject->tag2entID;
                target.xrayDnsStrategy = buildObject->xrayDnsStrategy;
                target.onResult = onResult;
                target.localFailures = localFailures;
                probe(target);
            }
            for (const auto &target : individualTargets) probe(target);
            batchDone.acquire(testCount);
            if (testCount == 0) return false;

            MW_show_log(isUrl ? "URL test for batch done." : "IP test for batch done.");
            runOnUiThread([=, this] {
                observer_->testedProfilesChanged(ids);
            });
            return false;
        };
        // The halves are built one after the other down to the profile at fault. When both halves fail with the
        // batch's own error the failure is not any one profile's, and it is logged once instead of 2N-1 builds.
        splitFailedBuild = [&runBatch, &splitFailedBuild, &untested, finishWithoutProbe](const Slice& slice, const QString& error) {
            const auto ids = [](const Slice& part) { QList<int> out; for (const auto& p : part) out << p->id; return out; };
            const auto first = slice.mid(0, slice.size() / 2), second = slice.mid(slice.size() / 2);
            const bool firstSame = runBatch(first, ids(first), error);
            const bool secondSame = runBatch(second, ids(second), error);
            if (firstSame && secondSame) {
                // Not one profile's fault: every profile of the batch still gets a final status, never a network one.
                MW_show_log(MainWindowTr::tr("Failed to build test config for batch: ") + error);
                for (const auto& profile : slice) {
                    untested.insert(profile->id);
                    finishWithoutProbe(profile, error);
                }
            }
            else if (firstSame) splitFailedBuild(first, error);
            else if (secondSame) splitFailedBuild(second, error);
        };

        std::shared_ptr<Configs::Group> currentGroup;
        QHash<int, QList<int>> tested;
        // The pool must hold as many probes as the user's concurrency allows: with a fixed 10 threads a test of
        // a large subscription ran at a third of the default 32 and dead servers held every slot for their timeout.
        pool_.setMaxThreadCount(std::clamp(Configs::dataManager->settingsRepo->test_concurrent, kTestRunnerPoolThreads, 128));
        for (int i = 0; i < profileIDs.length(); i += kTestRunnerBatchSize) {
            if (gate_.stopRequested.load()) break;
            const auto profileIDsSlice = profileIDs.mid(i, kTestRunnerBatchSize);
            auto profiles = Configs::dataManager->profilesRepo->GetProfileBatch(profileIDsSlice);
            if (isUrl && !currentGroup && !profiles.isEmpty()) {
                currentGroup = Configs::dataManager->groupsRepo->GetGroup(profiles[0]->gid);
            }
            for (const auto& profile : profiles) tested[profile->gid] << profile->id;
            if (isUrl) {
                for (const auto &profile : profiles) {
                    if (gate_.stopRequested.load()) break;
                    runBatch({profile}, {profile->id}, QString());
                }
            } else runBatch(profiles, profileIDsSlice, QString());
        }
        urlDone.acquire(urlCount);
        nativeDone.acquire(nativeCount);
        QList<int> confirmed;
        if (currentGroup && (currentGroup->auto_clear_unavailable ||
                (waitForSession ? currentGroup->sub_options.remove_unavailable : onVerdict != nullptr)) && !gate_.stopRequested.load()) {
            bool online = false;
            for (const auto &profile : Configs::dataManager->profilesRepo->GetProfileBatch(profileIDs)) {
                if (profile->gid != currentGroup->id) continue;
                if (profile->latency > 0) online = true;
                if (profile->IsUnavailable() && !untested.contains(profile->id) && !localFailures->all().contains(profile->id)) confirmed << profile->id;
            }
            if (!online) confirmed.clear();
            urlCount = nativeCount = 0;
            for (const auto &profile : Configs::dataManager->profilesRepo->GetProfileBatch(confirmed)) {
                if (gate_.stopRequested.load()) break;
                runBatch({profile}, {profile->id}, QString());
            }
            urlDone.acquire(urlCount);
            nativeDone.acquire(nativeCount);
            // Two network failures of this run only: a profile that could not be built, prepared or probed stays.
            const auto local = localFailures->all();
            confirmed.removeIf([&untested, &local](int id) { return untested.contains(id) || local.contains(id); });
            if (gate_.stopRequested.load()) confirmed.clear();
            // The subscription removes by this same verdict, never by re-reading the group.
            if (onVerdict && (!waitForSession || currentGroup->sub_options.remove_unavailable)) onVerdict(confirmed);
            if (!currentGroup->auto_clear_unavailable) confirmed.clear();
        }
        Configs::RepositionLater(tested, Configs::SortInput::TestResult);

        if (isUrl) {
            QMutexLocker lock(&urlMu_);
            for (int id : profileIDs) urlIds_.remove(id);
        }
        runOnUiThread([this, profileIDs, isUrl] {
            if (isUrl) clearTestState(profileIDs);
            else observer_->testStateChanged(profileIDs, -4);
        }, true);
        if (gate_.finishLatency(profileIDs)) observer_->testPanelsCleared();
        observer_->testViewChanged(true);
        finish();

        if (!confirmed.isEmpty()) {
            MW_show_log("URL test finished, clearing unavailable profiles...");
            runOnUiThread([=, this] {
               ProfileService::RemoveUnavailable(confirmed);
            });
        }
        MW_show_log(isUrl ? MainWindowTr::tr("URL test finished!") : MainWindowTr::tr("IP test finished!"));
    });
    return true;
}

bool TestRunner::runCompoundTests(const QList<int>& requestedIDs, const CompoundPlan& plan, const std::function<void()>& onFinished,
                                  bool interactive) {
    const auto finish = [onFinished] { if (onFinished) onFinished(); };
    const auto profileIDs = testRunnerWithoutAutoSelectors(requestedIDs);
    if (profileIDs.isEmpty() || (!plan.url && !plan.services && !plan.speed)) { finish(); return false; }
    if (isRunning()) {
        const auto text = MainWindowTr::tr("The last test did not finish completely, please wait. If it persists, please restart the program.");
        if (interactive) policy_->testSessionBusy(text);
        else MW_show_log(text);
        finish();
        return false;
    }

    // Each step starts from the main thread, once the session of the one before is closed.
    const auto speedStep = [this, plan, finish, interactive](const QList<int>& ids) {
        if (!plan.speed || ids.isEmpty()) { finish(); return; }
        runOnUiThread([this, ids, finish, interactive] { runSpeedTests(ids, false, finish, interactive); });
    };
    const auto serviceStep = [this, plan, finish, interactive, speedStep](const QList<int>& ids) {
        if (!plan.services || ids.isEmpty()) { speedStep(ids); return; }
        const auto since = QDateTime::currentSecsSinceEpoch();
        runOnUiThread([this, plan, finish, interactive, speedStep, ids, since] {
            runServiceSession(ids, false, [this, plan, finish, speedStep, ids, since] {
                if (stopRequested()) { finish(); return; }
                QList<int> passed;
                for (const auto& profile : Configs::dataManager->profilesRepo->GetProfileBatch(ids)) {
                    if (ServiceChecks::Reaches(profile->service_checks, plan.serviceIds, since)) passed << profile->id;
                }
                MW_show_log(RuText("Комплексный тест: проверку сервисов прошли %1 из %2").arg(passed.size()).arg(ids.size()));
                speedStep(passed);
            }, interactive, plan.serviceIds);
        });
    };
    if (!plan.url) { serviceStep(profileIDs); return true; }

    struct UrlStep {
        QMutex mu;
        QSet<int> working;
        QList<int> unavailable;
    };
    const auto url = std::make_shared<UrlStep>();
    return runLatencyGroup(LatencyKind::Url, profileIDs, [this, url, profileIDs, finish, serviceStep] {
        if (stopRequested()) { finish(); return; }
        QList<int> passed, unavailable;
        {
            QMutexLocker lock(&url->mu);
            for (const int id : profileIDs) if (url->working.contains(id)) passed << id;
            unavailable = url->unavailable;
        }
        MW_show_log(RuText("Комплексный тест: на проверку задержки ответили %1 из %2").arg(passed.size()).arg(profileIDs.size()));
        // Never with an empty list, which RemoveUnavailable reads as the whole current group.
        if (!unavailable.isEmpty()) runOnUiThread([unavailable] { ProfileService::RemoveUnavailable(unavailable); });
        serviceStep(passed);
    }, false, interactive, [url](const std::shared_ptr<Configs::Profile>& profile) {
        QMutexLocker lock(&url->mu);
        if (profile->IsWorking()) url->working.insert(profile->id);
        else url->working.remove(profile->id);
    }, plan.removeUnavailable ? std::function<void(const QList<int>&)>([url](const QList<int>& ids) {
        QMutexLocker lock(&url->mu);
        url->unavailable = ids;
    }) : std::function<void(const QList<int>&)>());
}

bool TestRunner::runSpeedTests(const QList<int>& requestedIDs, bool testCurrent,
                               const std::function<void()>& onFinished, bool interactive)
{
    const auto finish = [onFinished] { if (onFinished) onFinished(); };
    // A live-connection test stays valid for a selector: it measures whichever member carries traffic.
    const auto profileIDs = testCurrent ? requestedIDs : testRunnerWithoutAutoSelectors(requestedIDs);
    if (profileIDs.isEmpty() && !testCurrent) {
        finish();
        return false;
    }
    if (!gate_.beginSpeed()) {
        const auto text = MainWindowTr::tr("The last test did not finish completely, please wait. If it persists, please restart the program.");
        if (interactive) policy_->testSessionBusy(text);
        else MW_show_log(text);
        finish();
        return false;
    }
    sessionGen_.fetch_add(1);
    gate_.stopRequested.store(false);
    interactive_.store(interactive);

    testingCurrent_.store(testCurrent);
    const QList<int> speedIDs = testCurrent && runningProfileId() != -1 ? QList<int>{runningProfileId()} : profileIDs;
    runOnUiThread([this, speedIDs] { observer_->testStateChanged(speedIDs, 2); });

    runOnNewThread([this, profileIDs, speedIDs, testCurrent, finish]() {
        { QMutexLocker lk(&creditMu_); credited_.clear(); }
        QHash<int, QList<int>> tested;
        if (!testCurrent)
        {
            observer_->testPanelSeeded(TestKind::Speed, profileIDs.size());
            observer_->testViewChanged(true);
            auto runBatch = [this](const QList<std::shared_ptr<Configs::Profile>>& profileSlice) {
                auto buildObject = Configs::BuildTestConfig(profileSlice);
                if (!buildObject->error.isEmpty()) {
                    MW_show_log(MainWindowTr::tr("Failed to build batch test config: ") + buildObject->error);
                    return;
                }

                for (auto it = buildObject->fullConfigs.cbegin(); it != buildObject->fullConfigs.cend(); ++it) {
                    Target target;
                    target.coreConfig = it.value();
                    target.useDefaultOutbound = true;
                    target.entID = it.key();
                    target.qwdttConfig = buildObject->qwdttConfigs.value(it.key());
                    target.testCurrent = !target.qwdttConfig.isEmpty() && runningProfileId() == it.key();
                    runSpeedProbe(target);
                }

                if (!buildObject->outboundTags.empty()) {
                    Target target;
                    target.coreConfig = QJsonObject2QString(buildObject->coreConfig, false);
                    target.xrayConfig = buildObject->isXrayNeeded ? QJsonObject2QString(buildObject->xrayConfig, true) : "";
                    target.xrayFullConfigs = buildObject->xrayFullConfigs;
                    target.outboundTags = buildObject->outboundTags;
                    target.tag2entID = buildObject->tag2entID;
                    target.xrayDnsStrategy = buildObject->xrayDnsStrategy;
                    runSpeedProbe(target);
                }
            };
            const int stepSize = Configs::dataManager->settingsRepo->speed_test_mode == Configs::TestConfig::COUNTRY ? kTestRunnerBatchSize : 1;
            for (int i = 0; i < profileIDs.length(); i += stepSize) {
                if (gate_.stopRequested.load()) break;
                const auto profileIDsSlice = profileIDs.mid(i, stepSize);
                auto profiles = Configs::dataManager->profilesRepo->GetProfileBatch(profileIDsSlice);
                for (const auto& profile : profiles) tested[profile->gid] << profile->id;
                runBatch(profiles);
            }
        } else
        {
            observer_->testPanelSeeded(TestKind::Speed, 1);
            Target target;
            target.testCurrent = true;
            runSpeedProbe(target);
            testingCurrent_.store(false);
            if (const auto running = runningSnapshot_()) tested[running->gid] << running->id;
        }
        // A speed test also credits the traffic it moved.
        Configs::RepositionLater(tested, Configs::SortInput::TestResult);
        Configs::RepositionLater(tested, Configs::SortInput::Traffic);
        sessionGen_.fetch_add(1);
        observer_->testPanelsCleared();
        observer_->testViewChanged(true);
        runOnUiThread([this, speedIDs] { observer_->testStateChanged(speedIDs, 0); }, true);
        gate_.finishSpeed();
        finish();
        runOnUiThread([=,this]{
            observer_->testedProfilesChanged(profileIDs);
            MW_show_log(MainWindowTr::tr("Speedtest finished!"));
        });
    });
    return true;
}

void TestRunner::creditTraffic(const std::shared_ptr<Configs::Profile>& profile, const QString& tag, qint64 curUp, qint64 curDown)
{
    if (profile == nullptr || tag.isEmpty()) return;
    if (Configs::dataManager->settingsRepo->disable_traffic_stats) return;
    QMutexLocker lk(&creditMu_);
    auto& base = credited_[tag];
    const qint64 dUp = curUp >= base.first ? curUp - base.first : curUp;
    const qint64 dDown = curDown >= base.second ? curDown - base.second : curDown;
    base = qMakePair(curUp, curDown);
    if (dUp <= 0 && dDown <= 0) return;

    Stats::trafficStatsManager->AddConfigDelta(profile->id, dUp, dDown);
    Stats::trafficStatsManager->AddAppDelta(Stats::SPEEDTEST_APP_NAME, "", dUp, dDown, false);

    profile->traffic_uplink += dUp;
    profile->traffic_downlink += dDown;
    Configs::dataManager->profilesRepo->SaveTraffic(profile);
}

void TestRunner::pollSpeedTest(const QMap<QString, int>& tag2entID, bool testCurrent, quint64 gen)
{
    bool ok = false;
    const auto res = API::defaultClient->QueryCurrentSpeedTests(&ok);
    if (staleGen(gen)) return;
    if (!ok || !res.is_running.value())
    {
        return;
    }
    const libcore::SpeedTestResult result = res.result.value();
    const auto tag = QString::fromStdString(result.outbound_tag.value());
    // value(tag, -1), not operator[]: a const QMap yields 0 for a missing key.
    auto profile = testCurrent ? runningSnapshot_()
                               : Configs::dataManager->profilesRepo->GetProfile(tag2entID.value(tag, -1));
    if (profile == nullptr)
    {
        return;
    }
    creditTraffic(profile, tag, result.ul_bytes.value(), result.dl_bytes.value());
    runOnUiThread([this, profile, result, gen]
    {
        if (staleGen(gen)) return;
        const auto country = CountryNameToCode(QString::fromStdString(result.server_country.value()));
        QString liveText = profile->latency > 0 ? QString("%1 ms ").arg(profile->latency) : QString();
        if (!country.isEmpty()) liveText += CountryCodeToFlag(country);
        if (!result.dl_speed.value().empty()) liveText += " ↓" + QString::fromStdString(result.dl_speed.value());
        if (!result.ul_speed.value().empty()) liveText += " ↑" + QString::fromStdString(result.ul_speed.value());
        const bool measuring = !result.server_name.value().empty() || !result.dl_speed.value().empty() || !result.ul_speed.value().empty();
        observer_->testStateChanged({profile->id}, 2, country.isEmpty() && measuring ? QStringLiteral("unknown") : country, liveText);
        observer_->speedTestProgress(profile->outbound->name, result);
        observer_->testViewChanged(false);

        if (result.error.value().empty() && !result.cancelled.value())
        {
            if (!result.dl_speed.value().empty()) profile->dl_speed = QString::fromStdString(result.dl_speed.value());
            if (!result.ul_speed.value().empty()) profile->ul_speed = QString::fromStdString(result.ul_speed.value());
            if (profile->latency <= 0 && result.latency.value() > 0) profile->SetLatency(result.latency.value());
            if (!result.server_country.value().empty()) profile->test_country = CountryNameToCode(QString::fromStdString(result.server_country.value()));
            observer_->testedProfilesChanged({profile->id});
        }
    });
}

void TestRunner::pollCountryTest(const QMap<QString, int>& tag2entID, bool testCurrent, quint64 gen)
{
    bool ok = false;
    const auto res = API::defaultClient->QueryCountryTestResults(&ok);
    if (staleGen(gen)) return;
    if (!ok || res.results.empty())
    {
        return;
    }
    for (const auto& result : res.results)
    {
        observer_->testProgressed();
        observer_->testViewChanged(false);
        const auto tag = QString::fromStdString(result.outbound_tag.value());
        auto profile = testCurrent ? runningSnapshot_()
                                   : Configs::dataManager->profilesRepo->GetProfile(tag2entID.value(tag, -1));
        if (profile == nullptr)
        {
            continue;
        }
        runOnUiThread([this, profile, result]
        {
            if (result.error.value().empty() && !result.cancelled.value())
            {
                if (profile->latency <= 0 && result.latency.value() > 0) profile->SetLatency(result.latency.value());
                if (!result.server_country.value().empty()) profile->test_country = CountryNameToCode(QString::fromStdString(result.server_country.value()));
                observer_->testedProfilesChanged({profile->id});
            }
        });
    }
    observer_->testViewChanged(true);
}

void TestRunner::runSpeedProbe(const Target& target)
{
    if (gate_.stopRequested.load()) {
        MW_show_log(MainWindowTr::tr("Profile speed test aborted"));
        return;
    }

    sessionGen_.fetch_add(1);

    const auto speedtestConf = Configs::dataManager->settingsRepo->speed_test_mode;
    libcore::SpeedTestRequest req;
    testRunnerFillCommonTestReq(req, target);
    req.test_download = speedtestConf == Configs::TestConfig::FULL || speedtestConf == Configs::TestConfig::DL;
    req.test_upload = speedtestConf == Configs::TestConfig::FULL || speedtestConf == Configs::TestConfig::UL;
    req.simple_download = speedtestConf == Configs::TestConfig::SIMPLEDL;
    req.simple_download_addr = Configs::dataManager->settingsRepo->simple_dl_url.toStdString();
    req.test_current = target.testCurrent;
    req.timeout_ms = Configs::dataManager->settingsRepo->speed_test_timeout_ms;
    req.only_country = speedtestConf == Configs::TestConfig::COUNTRY;
    req.country_concurrency = Configs::dataManager->settingsRepo->test_concurrent;

    if (speedtestConf != Configs::TestConfig::COUNTRY) {
        observer_->testProgressed();
        observer_->testViewChanged(false);
    }

    const int contextID = target.testCurrent ? runningProfileId() : target.entID;

    bool rpcOK = false;
    QString coreError;
    libcore::SpeedTestResponse result;
    {
        TestRunnerResultPoller poller([this, gen = sessionGen_.load(), tag2entID = target.tag2entID, testCurrent = target.testCurrent, speedtestConf] {
            if (staleGen(gen)) return;
            if (speedtestConf == Configs::TestConfig::COUNTRY) pollCountryTest(tag2entID, testCurrent, gen);
            else pollSpeedTest(tag2entID, testCurrent, gen);
        }, kTestRunnerSpeedPollIntervalMs);

        result = API::defaultClient->SpeedTest(&rpcOK, req, &coreError);
    }

    if (!rpcOK || result.results.empty()) {
        if (!rpcOK) AssetUpdates::HandleXrayGeoError(policy_, coreError, contextName(contextID), interactive_.load());
        return;
    }

    for (const auto& res : result.results) {
        const int entid = target.testCurrent
                              ? runningProfileId()
                              : testRunnerResolveEntID(target.tag2entID, res.outbound_tag.value(), target.entID);
        if (entid == -1) {
            MW_show_log(MainWindowTr::tr("Something is very wrong, the subject ent cannot be found!"));
            continue;
        }

        auto ent = Configs::dataManager->profilesRepo->GetProfile(entid);
        if (ent == nullptr) {
            MW_show_log(MainWindowTr::tr("Profile manager data is corrupted, try again."));
            continue;
        }

        creditTraffic(ent, QString::fromStdString(res.outbound_tag.value()),
                      res.ul_bytes.value(), res.dl_bytes.value());

        if (res.cancelled.value()) continue;

        const auto error = QString::fromStdString(res.error.value());
        if (error.isEmpty()) {
            ent->dl_speed = QString::fromStdString(res.dl_speed.value());
            ent->ul_speed = QString::fromStdString(res.ul_speed.value());
            if (ent->latency <= 0 && res.latency.value() > 0) ent->SetLatency(res.latency.value());
            if (!res.server_country.value().empty()) ent->test_country = CountryNameToCode(QString::fromStdString(res.server_country.value()));
        } else {
            ent->dl_speed = "N/A";
            ent->ul_speed = "N/A";
            ent->SetLatency(error.startsWith("qWDTT test not started:") ? 0 : -1);
            ent->test_country = "";
            MW_show_log(MainWindowTr::tr("[%1] speed test error: %2").arg(ent->outbound->DisplayTypeAndName(), error));
        }
        Configs::dataManager->profilesRepo->Save(ent);
        // The row still holds what the live updates left (the first profile's often without its country): it rereads the saved result.
        runOnUiThread([this, entid] { observer_->testedProfilesChanged({entid}); observer_->testStateChanged({entid}, 0); });
    }
}
} // namespace Engine

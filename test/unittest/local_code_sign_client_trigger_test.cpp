/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Audit-issue evidence cases for LocalCodeSignClient.
 * 0001: regression guard for R3 (proxy IPC must not run under proxyMutex_), using an
 *       injected hanging fake proxy.
 * 0002: trigger issue 4: unload the real SA, then N threads sign concurrently through
 *       the reconnect path (functional assertions only, timings logged).
 * Dual singleton: this target compiles its own LocalCodeSignClient while the Kit in
 * liblocal_code_sign_sdk holds another, so every business call here goes directly
 * through GetLocalCodeSignClient(), never the Kit.
 * Trunk-era measurements and details: see local_code_sign_fix_notes.md.
 */

#include <chrono>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <string>
#include <sys/mman.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "access_token_setter.h"
#include "byte_buffer.h"
#include "code_sign_test_common.h"
#include "iservice_registry.h"
#define private public
#include "local_code_sign_client.h"
#undef private
#include "local_code_sign_interface.h"
#include "local_code_sign_kit.h"
#include "log.h"

using namespace OHOS::Security::CodeSign;
using namespace testing::ext;

namespace OHOS {
namespace Security {
namespace CodeSign {
// Already defined by local_code_sign_test.cpp in this target; declare only.
int GetEnforceFileResult();

static const std::string TRIGGER_AN_PATH = "/data/local/ark-cache/tmp/demo.an";
static constexpr int64_t HANG_MS = 2000;                 // simulated SA hang time
static constexpr int64_t LOCK_BLOCK_THRESHOLD_MS = 1000; // lock-blocking threshold
static constexpr uint32_t P4_THREAD_NUM = 4;             // issue-4 thread count
static constexpr int64_t UNLOAD_WAIT_MS = 5000;          // post-unload settle upper bound

// Fake proxy: each call sleeps HANG_MS, emulating a hung SA.
class HangingProxy : public LocalCodeSignInterface {
public:
    HangingProxy() = default;
    ~HangingProxy() override = default;

    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }

    int32_t InitLocalCertificate(const ByteBuffer &challenge, ByteBuffer &cert) override
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(HANG_MS));
        return CS_SUCCESS;
    }

    int32_t SignLocalCode(const std::string &ownerID, const std::string &filePath,
        ByteBuffer &signature) override
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(HANG_MS));
        return CS_SUCCESS;
    }

    int32_t SignLocalCodeByFd(const std::string &ownerID, int32_t fd,
        ByteBuffer &signature) override
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(HANG_MS));
        return CS_SUCCESS;
    }
};

class LocalCodeSignClientTriggerTest : public testing::Test {
public:
    LocalCodeSignClientTriggerTest() {};
    virtual ~LocalCodeSignClientTriggerTest() {};
    static void SetUpTestCase() {};
    static void TearDownTestCase() {};
    void SetUp() {};
    void TearDown() {};
};

/**
 * @tc.name: LocalCodeSignClientTriggerTest_0001
 * @tc.desc: regression guard for R3 (proxy IPC must run outside proxyMutex_): with a
 *           hanging proxy, the death callback must stay unblocked and a concurrent call
 *           pays only its own IPC; a lock-across-IPC regression blocks both and fails.
 * @tc.type: Func
 * @tc.require:
 */
HWTEST_F(LocalCodeSignClientTriggerTest, LocalCodeSignClientTriggerTest_0001, TestSize.Level1)
{
    LocalCodeSignClient *client = GetLocalCodeSignClient();
    ASSERT_NE(client, nullptr);
    client->localCodeSignProxy_ = new HangingProxy();

    // A: business call; on trunk it holds proxyMutex_ for the whole hang
    std::thread signer([]() {
        ByteBuffer sig;
        (void)GetLocalCodeSignClient()->SignLocalCode("", TRIGGER_AN_PATH, sig);
    });
    // let A enter the hung call first
    usleep(200 * 1000);

    // C: concurrent business call; on trunk it queues for A's lock, then hangs
    int64_t bizElapsedMs = 0;
    std::thread concurrentSigner([&bizElapsedMs]() {
        auto start = std::chrono::steady_clock::now();
        ByteBuffer sig;
        (void)GetLocalCodeSignClient()->SignLocalCode("", TRIGGER_AN_PATH, sig);
        bizElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
    });

    // death callback on the main thread; on trunk it waits for the hung IPC(s) here
    auto cbStart = std::chrono::steady_clock::now();
    client->OnRemoteLocalCodeSignSvrDied(wptr<IRemoteObject>());
    int64_t cbElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - cbStart).count();

    signer.join();
    concurrentSigner.join();
    client->localCodeSignProxy_ = nullptr; // restore state for later cases

    printf("[trigger_0001] death callback blocked: %lld ms, concurrent business: %lld ms"
        " (HANG=%lld ms)\n", static_cast<long long>(cbElapsedMs),
        static_cast<long long>(bizElapsedMs), static_cast<long long>(HANG_MS));

    // regression polarity: fixed code passes; trunk fails both (~1800/3800ms measured)
    EXPECT_LT(cbElapsedMs, LOCK_BLOCK_THRESHOLD_MS);
    EXPECT_LT(bizElapsedMs, HANG_MS + LOCK_BLOCK_THRESHOLD_MS);
}

/**
 * @tc.name: LocalCodeSignClientTriggerTest_0002
 * @tc.desc: trigger issue 4: after a real SA unload, N threads sign concurrently, each
 *           walking the full reconnect path (CheckLocalCodeSignProxy -> StartSA).
 *           Functional assertions only; per-thread timings are logged as evidence.
 * @tc.type: Func
 * @tc.require:
 */
HWTEST_F(LocalCodeSignClientTriggerTest, LocalCodeSignClientTriggerTest_0002, TestSize.Level2)
{
    if (GetEnforceFileResult() != CS_SUCCESS) {
        GTEST_SKIP() << "Local signing key not provisioned, skipping issue-4 trigger test";
    }
    LocalCodeSignClient *client = GetLocalCodeSignClient();
    ASSERT_NE(client, nullptr);

    // sign on the direct client instance via a per-call memfd
    auto signMemFd = []() -> int32_t {
        static const char data[] = "trigger test data for local code signing";
        int fd = memfd_create("trigger_sign", MFD_ALLOW_SEALING);
        if (fd < 0) {
            return CS_ERR_FILE_OPEN;
        }
        if (write(fd, data, sizeof(data)) != static_cast<ssize_t>(sizeof(data))) {
            close(fd);
            return CS_ERR_FILE_OPEN;
        }
        (void)lseek(fd, 0, SEEK_SET);
        ByteBuffer sig;
        int32_t ret = GetLocalCodeSignClient()->SignLocalCodeByFd("", fd, sig);
        close(fd);
        return ret;
    };

    // 1. sign once (compiler_service token) so the proxy is installed
    {
        uint64_t selfTokenId = GetSelfTokenID();
        EXPECT_TRUE(MockTokenId("compiler_service"));
        int32_t ret = signMemFd();
        EXPECT_EQ(0, SetSelfTokenID(selfTokenId));
        ASSERT_EQ(ret, CS_SUCCESS);
    }

    // 2. unload the real SA
    sptr<ISystemAbilityManager> samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    {
        uint64_t selfTokenId = GetSelfTokenID();
        EXPECT_TRUE(MockTokenId("local_code_sign"));
        int32_t ret = samgr->UnloadSystemAbility(LOCAL_CODE_SIGN_SA_ID);
        EXPECT_EQ(0, SetSelfTokenID(selfTokenId));
        ASSERT_EQ(ret, ERR_OK);
    }

    // 3. wait (<=5s) for the death callback and samgr registry cleanup, so no stale
    //    dead object gets re-installed
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(UNLOAD_WAIT_MS);
    while (std::chrono::steady_clock::now() < deadline) {
        if (client->localCodeSignProxy_.GetRefPtr() == nullptr &&
            samgr->CheckSystemAbility(LOCAL_CODE_SIGN_SA_ID) == nullptr) {
            break;
        }
        usleep(20 * 1000);
    }
    ASSERT_EQ(client->localCodeSignProxy_.GetRefPtr(), nullptr)
        << "death callback did not clear the proxy";
    ASSERT_EQ(samgr->CheckSystemAbility(LOCAL_CODE_SIGN_SA_ID), nullptr)
        << "samgr registry still holds the stale SA";

    // 4. N threads sign concurrently: all take the reconnect path
    std::vector<int32_t> rets(P4_THREAD_NUM, CS_SUCCESS);
    std::vector<int64_t> elapsedMs(P4_THREAD_NUM, 0);
    std::vector<std::thread> workers;
    for (uint32_t i = 0; i < P4_THREAD_NUM; i++) {
        workers.emplace_back([&rets, &elapsedMs, &signMemFd, i]() {
            auto start = std::chrono::steady_clock::now();
            uint64_t selfTokenId = GetSelfTokenID();
            EXPECT_TRUE(MockTokenId("compiler_service"));
            rets[i] = signMemFd();
            EXPECT_EQ(0, SetSelfTokenID(selfTokenId));
            elapsedMs[i] = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count();
        });
    }
    for (auto &worker : workers) {
        worker.join();
    }
    for (uint32_t i = 0; i < P4_THREAD_NUM; i++) {
        printf("[trigger_0002] thread %u: ret=%d elapsed=%lld ms\n", i, rets[i],
            static_cast<long long>(elapsedMs[i]));
        EXPECT_EQ(rets[i], CS_SUCCESS);
    }
}
}
}
}

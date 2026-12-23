/*
 * Copyright (c) 2023-2026 Huawei Device Co., Ltd.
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

#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <gtest/hwext/gtest-multithread.h>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "access_token_setter.h"
#include "byte_buffer.h"
#include "code_sign_test_common.h"
#include "code_sign_utils.h"
#include "local_code_sign_kit.h"
#include "local_key_helper.h"
#include "log.h"

using namespace OHOS::Security::CodeSign;
using namespace std;
using namespace testing::ext;
using namespace testing::mt;

namespace OHOS {
namespace Security {
namespace CodeSign {
static constexpr uint32_t MULTI_THREAD_NUM = 10;
static constexpr int64_t BUFFER_SIZE = 1024;
static const std::string AN_BASE_PATH = "/data/local/ark-cache/tmp/multi_thread/";
static const std::string ORIGIN_AN_FILE = AN_BASE_PATH + "demo.an";
static const std::string DEMO_WITHOWNER_ID = AN_BASE_PATH + "demoWithownerID.an";

static const char *VALID_CALLER = "compiler_service";
static const char *CERT_CALLER = "key_enable";

uint64_t GetFileSize(int32_t fd)
{
    struct stat st;
    if (fstat(fd, &st) != 0) {
        LOG_ERROR("Stat file failed, errno = <%{public}d, %{public}s>",
            errno, strerror(errno));
        return 0;
    }
    return st.st_size;
}

static bool DupFile(const std::string &path)
{
    int32_t fin = open(ORIGIN_AN_FILE.c_str(), O_RDONLY);
    if (fin < 0) {
        return false;
    }
    uint32_t fileSize = GetFileSize(fin);
    int32_t fout = open(path.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0777);
    if (fout < 0) {
        close(fin);
        return false;
    }
    ssize_t curSize = 0;
    char buffer[BUFFER_SIZE];
    bool ret = true;
    while (curSize < fileSize) {
        ssize_t len = read(fin, buffer, BUFFER_SIZE);
        if (len <= 0) {
            break;
        }
        curSize += len;
        write(fout, buffer, len);
    }
    close(fin);
    close(fout);
    return ret;
}

void LocalCodeSignAndEnforce()
{
    ByteBuffer sig;
    uint64_t selfTokenId = GetSelfTokenID();
    EXPECT_TRUE(MockTokenId(VALID_CALLER));
    int ret = LocalCodeSignKit::SignLocalCode(ORIGIN_AN_FILE, sig);
    std::thread::id thisId = std::this_thread::get_id();
    std::ostringstream oss;
    oss << thisId;
    std::string thisIdStr = oss.str();
    std::string tmpFileName = AN_BASE_PATH + thisIdStr + ".an";
    EXPECT_EQ(DupFile(tmpFileName), true);
    EXPECT_EQ(0, SetSelfTokenID(selfTokenId));
    EXPECT_EQ(ret, CS_SUCCESS);
    ret = CodeSignUtils::EnforceCodeSignForFile(tmpFileName, sig);
    EXPECT_EQ(ret, GetEnforceFileResult());
}

void LocalCodeSignAndEnforceWithOwnerID()
{
    ByteBuffer sig;
    uint64_t selfTokenId = GetSelfTokenID();
    EXPECT_TRUE(MockTokenId(VALID_CALLER));
    std::string ownerID = "AppName123";
    int ret = LocalCodeSignKit::SignLocalCode(ownerID, DEMO_WITHOWNER_ID, sig);
    std::thread::id thisId = std::this_thread::get_id();
    std::ostringstream oss;
    oss << thisId;
    std::string thisIdStr = oss.str();
    std::string tmpFileName = AN_BASE_PATH + thisIdStr + "demoWithownerID.an";
    EXPECT_EQ(DupFile(tmpFileName), true);
    EXPECT_EQ(0, SetSelfTokenID(selfTokenId));
    EXPECT_EQ(ret, CS_SUCCESS);
    ret = CodeSignUtils::EnforceCodeSignForFile(tmpFileName, sig);
    EXPECT_EQ(ret, GetEnforceFileResult());
}

class MultiThreadLocalSignTest : public testing::Test {
public:
    MultiThreadLocalSignTest() {};
    virtual ~MultiThreadLocalSignTest() {};
    static void SetUpTestCase() {};
    static void TearDownTestCase() {};
    void SetUp() {};
    void TearDown() {};
};

/**
 * @tc.name: MultiThreadLocalSignTest_0001
 * @tc.desc: sign AN files and enforce using multi threads
 * @tc.type: Func
 * @tc.require:
 */
HWMTEST_F(MultiThreadLocalSignTest, MultiThreadLocalSignTest_0001, TestSize.Level1, MULTI_THREAD_NUM)
{
    LocalCodeSignAndEnforce();
}

/**
 * @tc.name: MultiThreadLocalSignTest_0002
 * @tc.desc: sign AN files with owner ID and enforce using multi threads
 * @tc.type: Func
 * @tc.require:
 */
HWMTEST_F(MultiThreadLocalSignTest, MultiThreadLocalSignTest_0002, TestSize.Level1, MULTI_THREAD_NUM)
{
    LocalCodeSignAndEnforceWithOwnerID();
}

void LocalCodeSignInitCertConcurrent()
{
    ByteBuffer cert;
    uint64_t selfTokenId = GetSelfTokenID();
    EXPECT_TRUE(MockTokenId(CERT_CALLER));
    int ret = LocalCodeSignKit::InitLocalCertificate(cert);
    EXPECT_EQ(0, SetSelfTokenID(selfTokenId));
    EXPECT_EQ(ret, CS_SUCCESS);
    EXPECT_GT(cert.GetSize(), 0U);
}

/**
 * @tc.name: MultiThreadLocalSignTest_0003
 * @tc.desc: init local certificate concurrently. The SA-side challenge handshake must
 *           stay atomic (keyMutex_); an interleaved handshake yields CS_ERR_VERIFY_CERT
 *           since each thread's leaf cert embeds its own random challenge.
 * @tc.type: Func
 * @tc.require:
 */
HWMTEST_F(MultiThreadLocalSignTest, MultiThreadLocalSignTest_0003, TestSize.Level1, MULTI_THREAD_NUM)
{
    LocalCodeSignInitCertConcurrent();
}

/**
 * @tc.name: MultiThreadLocalSignTest_0004
 * @tc.desc: concurrent InitLocalCertificate must give each thread its own challenge-
 *           embedded cert; identical certs mean a stale cert was shared across threads.
 * @tc.type: Func
 * @tc.require:
 */
HWTEST_F(MultiThreadLocalSignTest, MultiThreadLocalSignTest_0004, TestSize.Level1)
{
    std::mutex certsMutex;
    std::vector<ByteBuffer> certs;
    std::vector<std::thread> workers;
    for (uint32_t i = 0; i < MULTI_THREAD_NUM; i++) {
        workers.emplace_back([&certs, &certsMutex]() {
            ByteBuffer cert;
            uint64_t selfTokenId = GetSelfTokenID();
            EXPECT_TRUE(MockTokenId(CERT_CALLER));
            int ret = LocalCodeSignKit::InitLocalCertificate(cert);
            EXPECT_EQ(0, SetSelfTokenID(selfTokenId));
            EXPECT_EQ(ret, CS_SUCCESS);
            if (ret != CS_SUCCESS) {
                return;
            }
            std::lock_guard<std::mutex> lock(certsMutex);
            certs.push_back(cert);
        });
    }
    for (auto &worker : workers) {
        worker.join();
    }
    ASSERT_EQ(certs.size(), MULTI_THREAD_NUM);
    for (size_t i = 0; i < certs.size(); i++) {
        EXPECT_GT(certs[i].GetSize(), 0U);
        for (size_t j = i + 1; j < certs.size(); j++) {
            bool same = certs[i].GetSize() == certs[j].GetSize() &&
                memcmp(certs[i].GetBuffer(), certs[j].GetBuffer(), certs[i].GetSize()) == 0;
            EXPECT_FALSE(same) << "thread " << i << " and thread " << j
                << " got the same certificate";
        }
    }
}

/**
 * @tc.name: MultiThreadLocalSignTest_0005
 * @tc.desc: mixed-caller concurrency: half the threads InitLocalCertificate (key_enable)
 *           and half SignLocalCode (compiler_service) at once, the single-process analog
 *           of the cross-process overlap; SA-side keyMutex_ must serialize the load.
 * @tc.type: Func
 * @tc.require:
 */
HWTEST_F(MultiThreadLocalSignTest, MultiThreadLocalSignTest_0005, TestSize.Level1)
{
    std::vector<std::thread> workers;
    for (uint32_t i = 0; i < MULTI_THREAD_NUM; i++) {
        bool isInit = (i % 2 == 0); // half InitLocalCertificate, half SignLocalCode
        workers.emplace_back([isInit]() {
            uint64_t selfTokenId = GetSelfTokenID();
            int ret;
            if (isInit) {
                EXPECT_TRUE(MockTokenId(CERT_CALLER));
                ByteBuffer cert;
                ret = LocalCodeSignKit::InitLocalCertificate(cert);
                EXPECT_EQ(0, SetSelfTokenID(selfTokenId));
                EXPECT_EQ(ret, CS_SUCCESS);
                EXPECT_GT(cert.GetSize(), 0U);
            } else {
                EXPECT_TRUE(MockTokenId(VALID_CALLER));
                ByteBuffer sig;
                ret = LocalCodeSignKit::SignLocalCode(ORIGIN_AN_FILE, sig);
                EXPECT_EQ(0, SetSelfTokenID(selfTokenId));
                EXPECT_EQ(ret, CS_SUCCESS);
                EXPECT_GT(sig.GetSize(), 0U);
            }
        });
    }
    for (auto &worker : workers) {
        worker.join();
    }
}
} // namespace CodeSign
} // namespace Security
} // namespace OHOS
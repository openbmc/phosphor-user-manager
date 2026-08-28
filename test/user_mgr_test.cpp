#include "mock_user_mgr.hpp"
#include "user_mgr.hpp"

#include <grp.h>
#include <unistd.h>

#include <sdbusplus/test/sdbus_mock.hpp>
#include <xyz/openbmc_project/Common/error.hpp>
#include <xyz/openbmc_project/User/Common/error.hpp>

#include <cerrno>
#include <chrono>
#include <exception>
#include <filesystem>
#include <fstream>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

namespace phosphor
{
namespace user
{

using ::testing::_;
using ::testing::Return;
using ::testing::StrEq;
using ::testing::Throw;

using InternalFailure =
    sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure;
using NotAllowed = sdbusplus::xyz::openbmc_project::Common::Error::NotAllowed;
using UserNameDoesNotExist =
    sdbusplus::xyz::openbmc_project::User::Common::Error::UserNameDoesNotExist;

namespace
{
inline static constexpr auto secondsPerDay =
    std::chrono::duration_cast<std::chrono::seconds>(std::chrono::days{1})
        .count();

uint64_t getEpochTimeNow()
{
    using namespace std::chrono;

    return duration_cast<seconds>(system_clock::now().time_since_epoch())
        .count();
}

std::string getNextUserName()
{
    static std::string userName{"testUserName"};
    static int id{0};

    return userName + std::to_string(id++);
}

struct PasswordInfo
{
    long lastChangeDate;
    long maxAge;
};

struct PasswordExpirationInfo
{
    long lastChangeDate;
    long oldmaxAge;
    long newMaxAge;
    uint64_t passwordExpiration;
};

void fillPasswordExpiration(
    const long lastChangeDaysAgo, const long oldPasswordAge,
    const long nextPasswordChangeInDays, PasswordExpirationInfo& info)
{
    using namespace std::chrono;

    info.lastChangeDate =
        duration_cast<days>(seconds{getEpochTimeNow()}).count() -
        lastChangeDaysAgo;

    info.oldmaxAge = oldPasswordAge;
    info.newMaxAge = nextPasswordChangeInDays + lastChangeDaysAgo;

    info.passwordExpiration =
        getEpochTimeNow() + nextPasswordChangeInDays * secondsPerDay;
}

uint64_t makeTime(long daysFromNow)
{
    using namespace std::chrono;
    const auto now =
        duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
    return now + daysFromNow * secondsPerDay;
}

long makeDate(long daysFromNow)
{
    using namespace std::chrono;
    const auto now =
        duration_cast<days>(system_clock::now().time_since_epoch()).count();
    return now + daysFromNow;
}

} // namespace

class TestUserMgr : public testing::Test
{
  public:
    testing::NiceMock<sdbusplus::SdBusMock> sdBusMock;
    sdbusplus::bus_t bus;
    MockManager mockManager;

    TestUserMgr() :
        bus(sdbusplus::get_mocked_new(&sdBusMock)), mockManager(bus, objpath)
    {}

    void createLocalUser(const std::string& userName,
                         std::vector<std::string> groupNames,
                         const std::string& priv, bool enabled)
    {
        sdbusplus::object_path tempObjPath(usersObjPath);
        tempObjPath /= userName;
        std::string userObj(tempObjPath);
        if (enabled)
        {
            ON_CALL(mockManager, isUserEnabled)
                .WillByDefault(testing::Return(true));
        }
        else
        {
            ON_CALL(mockManager, isUserEnabled)
                .WillByDefault(testing::Return(false));
        }

        const uint64_t accountExpiration =
            enabled ? mockManager.getDefaultAccountExpiration() : 0;

        mockManager.usersList.emplace(
            userName,
            std::make_unique<phosphor::user::Users>(
                mockManager.bus, userObj.c_str(), groupNames, priv, enabled,
                std::nullopt, accountExpiration, mockManager));
    }

    DbusUserObj createPrivilegeMapperDbusObject(void)
    {
        DbusUserObj object;
        DbusUserObjValue objValue;

        DbusUserObjPath objPath("/xyz/openbmc_project/user/ldap/openldap");
        DbusUserPropVariant enabled(true);
        DbusUserObjProperties property = {std::make_pair("Enabled", enabled)};
        std::string intf = "xyz.openbmc_project.Object.Enable";
        objValue.emplace(intf, property);
        object.emplace(objPath, objValue);

        DbusUserObjPath objectPath(
            "/xyz/openbmc_project/user/ldap/openldap/role_map/1");
        std::string group = "ldapGroup";
        std::string priv = "priv-admin";
        DbusUserObjProperties properties = {std::make_pair("GroupName", group),
                                            std::make_pair("Privilege", priv)};
        std::string interface = "xyz.openbmc_project.User.PrivilegeMapperEntry";

        objValue.emplace(interface, properties);
        object.emplace(objectPath, objValue);

        return object;
    }

    DbusUserObj createLdapConfigObjectWithoutPrivilegeMapper(void)
    {
        DbusUserObj object;
        DbusUserObjValue objValue;

        DbusUserObjPath objPath("/xyz/openbmc_project/user/ldap/openldap");
        DbusUserPropVariant enabled(true);
        DbusUserObjProperties property = {std::make_pair("Enabled", enabled)};
        std::string intf = "xyz.openbmc_project.Object.Enable";
        objValue.emplace(intf, property);
        object.emplace(objPath, objValue);
        return object;
    }

    auto& getUser(const std::string& userName)
    {
        return *mockManager.usersList[userName].get();
    }

    void testPasswordExpirationSet(const std::string& userName,
                                   const PasswordInfo& oldInfo,
                                   const PasswordInfo& newInfo)
    {
        EXPECT_CALL(mockManager, getShadowData(testing::StrEq(userName), _))
            .WillOnce([&oldInfo](auto, struct spwd& spwd) {
                spwd.sp_lstchg = oldInfo.lastChangeDate;
                spwd.sp_max = oldInfo.maxAge;
            });

        EXPECT_CALL(mockManager, executeUserPasswordExpiration(
                                     testing::StrEq(userName),
                                     newInfo.lastChangeDate, newInfo.maxAge))
            .Times(1);

        createLocalUser(userName, {"ssh"}, "priv-admin", true);

        const auto expirationTime =
            (newInfo.lastChangeDate + newInfo.maxAge) * secondsPerDay;

        auto& user = getUser(userName);
        EXPECT_EQ(expirationTime, user.passwordExpiration(expirationTime));
        EXPECT_EQ(expirationTime, user.passwordExpiration());
    }

    void testPasswordExpirationReset(const std::string& userName,
                                     const PasswordInfo& info)
    {
        EXPECT_CALL(mockManager, getShadowData(testing::StrEq(userName), _))
            .WillOnce([&info](auto, struct spwd& spwd) {
                spwd.sp_lstchg = info.lastChangeDate;
                spwd.sp_max = info.maxAge;
            });

        EXPECT_CALL(mockManager,
                    executeUserPasswordExpiration(
                        testing::StrEq(userName), info.lastChangeDate,
                        mockManager.getUnexpiringPasswordAge()))
            .Times(1);

        createLocalUser(userName, {"ssh"}, "priv-admin", true);

        const auto expirationTime = UserMgr::getUnexpiringPasswordTime();

        auto& user = getUser(userName);
        EXPECT_EQ(expirationTime, user.passwordExpiration(expirationTime));
        EXPECT_EQ(expirationTime, user.passwordExpiration());
    }

    void testPasswordExpirationGet(const std::string& userName,
                                   const PasswordInfo& info,
                                   const uint64_t expectedPasswordExpiration)
    {
        EXPECT_CALL(mockManager, getShadowData(testing::StrEq(userName), _))
            .WillOnce([&info](auto, struct spwd& spwd) {
                spwd.sp_lstchg = info.lastChangeDate;
                spwd.sp_max = info.maxAge;
            });

        createLocalUser(userName, {"ssh"}, "priv-admin", true);

        EXPECT_EQ(mockManager.getPasswordExpiration(userName),
                  expectedPasswordExpiration);
    }

    void testAccountExpirationSet(const std::string& userName,
                                  const bool enabledOnCreate,
                                  const uint64_t expiration)
    {
        EXPECT_CALL(mockManager,
                    executeUserAccountExpiration(StrEq(userName), expiration))
            .Times(1);

        // create user with specified enabled state
        createLocalUser(userName, {"ssh"}, "priv-admin", enabledOnCreate);

        auto& user = getUser(userName);
        EXPECT_EQ(expiration, user.accountExpiration(expiration));
        EXPECT_EQ(expiration, user.accountExpiration());

        // call base class function returning attribute from D-Bus,
        // check enabled state affected by account expiration
        bool enabledAfter = user.UsersIface::userEnabled();
        EXPECT_EQ(expiration > getEpochTimeNow(), enabledAfter);
    }

    void testAccountExpirationReset(const std::string& userName,
                                    const bool enabledOnCreate,
                                    const uint64_t expiration)
    {
        EXPECT_CALL(mockManager, executeUserAccountExpiration(
                                     testing::StrEq(userName),
                                     std::numeric_limits<int>::max()))
            .Times(1);
        EXPECT_CALL(mockManager,
                    executeUserAccountExpiration(StrEq(userName), expiration))
            .Times(1);

        // create user with specified enabled state
        createLocalUser(userName, {"ssh"}, "priv-admin", enabledOnCreate);

        auto& user = getUser(userName);
        const uint64_t defaultExpiration =
            mockManager.getDefaultAccountExpiration();

        EXPECT_EQ(expiration, user.accountExpiration(expiration));
        EXPECT_EQ(defaultExpiration, user.accountExpiration(defaultExpiration));
        EXPECT_EQ(defaultExpiration, user.accountExpiration());

        // call base class function returning attribute from D-Bus,
        // check enabled state affected by account expiration
        bool enabledAfter = user.UsersIface::userEnabled();
        EXPECT_TRUE(enabledAfter);
    }

    void testAccountExpirationGet(const std::string& userName,
                                  const uint64_t expirationDate,
                                  const uint64_t expectedExpiration)
    {
        EXPECT_CALL(mockManager, getShadowData(testing::StrEq(userName), _))
            .WillOnce([&expirationDate](auto, struct spwd& spwd) {
                spwd.sp_expire = expirationDate;
            });

        createLocalUser(userName, {"ssh"}, "priv-admin", true);

        EXPECT_EQ(mockManager.getAccountExpiration(userName),
                  expectedExpiration);
    }

    void testAccountExpirationChange(const std::string& userName,
                                     const bool enabledOnCreate)
    {
        const bool enabledAfter = !enabledOnCreate;
        const long expirationShadowAfter =
            enabledAfter ? std::numeric_limits<int>::max() : 0;
        const uint64_t expiration =
            enabledAfter ? mockManager.getDefaultAccountExpiration()
                         : mockManager.getUnexpiringAccountExpiration();

        EXPECT_CALL(mockManager,
                    executeUserModifyUserEnable(StrEq(userName), enabledAfter))
            .Times(1);
        EXPECT_CALL(mockManager, getShadowData(StrEq(userName), _))
            .WillOnce([&expirationShadowAfter](auto, struct spwd& spwd) {
                spwd.sp_expire = expirationShadowAfter;
            });

        createLocalUser(userName, {"ssh"}, "priv-admin", enabledOnCreate);

        auto& user = getUser(userName);

        // change enabled state and check account expiration
        // affected by enabled state
        user.userEnabled(enabledAfter);
        EXPECT_EQ(expiration, user.accountExpiration());
    }
};

TEST_F(TestUserMgr, ldapEntryDoesNotExist)
{
    std::string userName = "user";
    UserInfoMap userInfo;

    EXPECT_CALL(mockManager, getPrimaryGroup(userName))
        .WillRepeatedly(Throw(UserNameDoesNotExist()));
    EXPECT_THROW(userInfo = mockManager.getUserInfo(userName),
                 UserNameDoesNotExist);
}

TEST_F(TestUserMgr, localUser)
{
    UserInfoMap userInfo;
    std::string userName = "testUser";
    std::string privilege = "priv-admin";
    std::vector<std::string> groups{"testGroup"};
    // Create local user
    createLocalUser(userName, groups, privilege, true);
    EXPECT_CALL(mockManager, userLockedForFailedAttempt(userName)).Times(1);
    userInfo = mockManager.getUserInfo(userName);

    EXPECT_EQ(privilege, std::get<std::string>(userInfo["UserPrivilege"]));
    EXPECT_EQ(groups,
              std::get<std::vector<std::string>>(userInfo["UserGroups"]));
    EXPECT_EQ(true, std::get<bool>(userInfo["UserEnabled"]));
    EXPECT_EQ(false, std::get<bool>(userInfo["UserLockedForFailedAttempt"]));
    EXPECT_EQ(false, std::get<bool>(userInfo["UserPasswordExpired"]));
    // check password expiration against default value
    EXPECT_EQ(mockManager.getDefaultPasswordExpiration(),
              std::get<Expiration>(userInfo["PasswordExpiration"]));
    EXPECT_EQ(false, std::get<bool>(userInfo["RemoteUser"]));
}

TEST_F(TestUserMgr, ldapUserWithPrivMapper)
{
    UserInfoMap userInfo;
    std::string userName = "ldapUser";
    std::string ldapGroup = "ldapGroup";
    gid_t primaryGid = 1000;

    EXPECT_CALL(mockManager, getPrimaryGroup(userName))
        .WillRepeatedly(Return(primaryGid));
    // Create privilege mapper dbus object
    DbusUserObj object = createPrivilegeMapperDbusObject();
    EXPECT_CALL(mockManager, getPrivilegeMapperObject())
        .WillRepeatedly(Return(object));
    EXPECT_CALL(mockManager, isGroupMember(userName, primaryGid, ldapGroup))
        .WillRepeatedly(Return(true));
    userInfo = mockManager.getUserInfo(userName);
    EXPECT_EQ(true, std::get<bool>(userInfo["RemoteUser"]));
    EXPECT_EQ("priv-admin", std::get<std::string>(userInfo["UserPrivilege"]));
}

TEST_F(TestUserMgr, ldapUserWithoutPrivMapper)
{
    using ::testing::_;

    UserInfoMap userInfo;
    std::string userName = "ldapUser";
    std::string ldapGroup = "ldapGroup";
    gid_t primaryGid = 1000;

    EXPECT_CALL(mockManager, getPrimaryGroup(userName))
        .WillRepeatedly(Return(primaryGid));
    // Create LDAP config object without privilege mapper
    DbusUserObj object = createLdapConfigObjectWithoutPrivilegeMapper();
    EXPECT_CALL(mockManager, getPrivilegeMapperObject())
        .WillRepeatedly(Return(object));
    EXPECT_CALL(mockManager, isGroupMember(_, _, _)).Times(0);
    userInfo = mockManager.getUserInfo(userName);
    EXPECT_EQ(true, std::get<bool>(userInfo["RemoteUser"]));
    EXPECT_EQ("", std::get<std::string>(userInfo["UserPrivilege"]));
}

TEST_F(TestUserMgr, PasswordExpiration)
{
    testPasswordExpirationSet(getNextUserName(), {2, 10}, {2, 3});
}

TEST_F(TestUserMgr, PasswordExpirationLastChangeNegative)
{
    using namespace std::chrono;

    const long lastChangeDate =
        duration_cast<days>(seconds{getEpochTimeNow()}).count();

    testPasswordExpirationSet(getNextUserName(), {-2, 15}, {lastChangeDate, 3});
}

TEST_F(TestUserMgr, PasswordExpirationLastChangeZero)
{
    using namespace std::chrono;

    const long lastChangeDate =
        duration_cast<days>(seconds{getEpochTimeNow()}).count();

    testPasswordExpirationSet(getNextUserName(), {0, 7}, {lastChangeDate, 6});
}

TEST_F(TestUserMgr, PasswordExpirationLastMaxAgeNegative)
{
    testPasswordExpirationSet(getNextUserName(), {10, -5}, {10, 6});
}

TEST_F(TestUserMgr, PasswordExpirationReset)
{
    testPasswordExpirationReset(getNextUserName(), {2, 10});
}

TEST_F(TestUserMgr, PasswordExpirationResetLastChangeNegative)
{
    testPasswordExpirationReset(getNextUserName(), {-5, 8});
}

TEST_F(TestUserMgr, PasswordExpirationResetLastChangeZero)
{
    testPasswordExpirationReset(getNextUserName(), {0, 13});
}

TEST_F(TestUserMgr, PasswordExpirationResetMaxAgeNegative)
{
    testPasswordExpirationReset(getNextUserName(), {2, -2});
}

TEST_F(TestUserMgr, PasswordExpirationGet)
{
    constexpr long lastChangeDate = 7;
    constexpr long passwordAge = 4;
    constexpr uint64_t expirationTime =
        (lastChangeDate + passwordAge) * secondsPerDay;

    testPasswordExpirationGet(getNextUserName(), {lastChangeDate, passwordAge},
                              expirationTime);
}

TEST_F(TestUserMgr, PasswordExpirationSetDefault)
{
    const std::string userName = getNextUserName();

    createLocalUser(userName, {"ssh"}, "priv-admin", true);

    auto& user = getUser(userName);

    EXPECT_EQ(user.passwordExpiration(UserMgr::getUnexpiringPasswordTime()),
              UserMgr::getUnexpiringPasswordTime());

    EXPECT_EQ(user.passwordExpiration(UserMgr::getDefaultPasswordExpiration()),
              UserMgr::getDefaultPasswordExpiration());
}

TEST_F(TestUserMgr, PasswordExpirationGetDefault)
{
    const std::string userName = getNextUserName();

    createLocalUser(userName, {"ssh"}, "priv-admin", true);

    auto& user = getUser(userName);

    EXPECT_EQ(user.passwordExpiration(),
              UserMgr::getDefaultPasswordExpiration());
}

TEST_F(TestUserMgr, PasswordExpirationGetLastChangeNegative)
{
    testPasswordExpirationGet(getNextUserName(), {-5, 8},
                              UserMgr::getUnexpiringPasswordTime());
}

TEST_F(TestUserMgr, PasswordExpirationGetLastChangeZero)
{
    using namespace std::chrono;

    const std::string userName = getNextUserName();
    constexpr long lastChangeDate = 0;
    constexpr long passwordAge = 4;

    EXPECT_CALL(mockManager, getShadowData(testing::StrEq(userName), _))
        .WillOnce([](auto, struct spwd& spwd) {
            spwd.sp_lstchg = lastChangeDate;
            spwd.sp_max = passwordAge;
        });

    createLocalUser(userName, {"ssh"}, "priv-admin", true);

    auto expirationTime =
        duration_cast<minutes>(seconds{getEpochTimeNow()}).count();
    auto time = duration_cast<minutes>(
                    seconds{mockManager.getPasswordExpiration(userName)})
                    .count();

    // compare expiration time in minutes to avoid situation where times
    // measured in second can be different
    EXPECT_EQ(time, expirationTime);
}

TEST_F(TestUserMgr, PasswordExpirationGetMaxAgeNegative)
{
    testPasswordExpirationGet(getNextUserName(), {12, -2},
                              UserMgr::getUnexpiringPasswordTime());
}

TEST_F(TestUserMgr, PasswordExpirationShadowFail)
{
    const std::string userName = getNextUserName();

    EXPECT_CALL(mockManager, getShadowData(testing::StrEq(userName), _))
        .WillOnce([]() {
            throw sdbusplus::xyz::openbmc_project::Common::Error::
                InternalFailure();
        });

    EXPECT_CALL(mockManager, executeUserPasswordExpiration(_, _, _)).Times(0);

    createLocalUser(userName, {"ssh"}, "priv-admin", true);
    auto& user = getUser(userName);

    const auto oldTime = user.passwordExpiration();

    EXPECT_THROW(
        user.passwordExpiration(0),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
    EXPECT_EQ(oldTime, user.passwordExpiration());
}

TEST_F(TestUserMgr, PasswordExpirationInvalidDate)
{
    const std::string userName = getNextUserName();

    EXPECT_CALL(mockManager, getShadowData(testing::StrEq(userName), _))
        .WillOnce([](auto, struct spwd& spwd) {
            spwd.sp_lstchg = 2;
            spwd.sp_max = 2;
        });

    EXPECT_CALL(mockManager, executeUserPasswordExpiration(_, _, _)).Times(0);

    createLocalUser(userName, {"ssh"}, "priv-admin", true);
    auto& user = getUser(userName);

    const auto oldTime = user.passwordExpiration();

    EXPECT_THROW(
        user.passwordExpiration(1),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
    EXPECT_EQ(oldTime, user.passwordExpiration());
}

TEST_F(TestUserMgr, PasswordExpirationExecFail)
{
    const std::string userName = getNextUserName();

    constexpr long lastChangeDate = 3;
    EXPECT_CALL(mockManager, getShadowData(testing::StrEq(userName), _))
        .WillOnce([](auto, struct spwd& spwd) {
            spwd.sp_lstchg = lastChangeDate;
            spwd.sp_max = 5;
        });

    constexpr long passwordAge = 11;
    EXPECT_CALL(mockManager,
                executeUserPasswordExpiration(testing::StrEq(userName),
                                              lastChangeDate, passwordAge))
        .WillOnce([]() { throw std::exception(); });

    createLocalUser(userName, {"ssh"}, "priv-admin", true);
    auto& user = getUser(userName);

    const auto oldTime = user.passwordExpiration();
    const auto expirationTime = (lastChangeDate + passwordAge) * secondsPerDay;

    EXPECT_THROW(
        user.passwordExpiration(expirationTime),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
    EXPECT_EQ(oldTime, user.passwordExpiration());
}

TEST_F(TestUserMgr, AccountExpirationMake)
{
    constexpr auto unexpiring = "1970-01-01";
    constexpr auto defaultExpiration = "2147483647";
    constexpr uint64_t expirationPast = 946684800;
    constexpr uint64_t expirationFuture = 4102444800;

    // disabled account expiration is 1970-01-01
    EXPECT_EQ(mockManager.makeAccountExpiration(false, std::nullopt),
              unexpiring);
    EXPECT_EQ(mockManager.makeAccountExpiration(false, expirationPast),
              unexpiring);
    EXPECT_EQ(mockManager.makeAccountExpiration(false, expirationFuture),
              unexpiring);
    EXPECT_EQ(mockManager.makeAccountExpiration(
                  false, mockManager.getUnexpiringAccountExpiration()),
              unexpiring);
    EXPECT_EQ(mockManager.makeAccountExpiration(
                  false, mockManager.getDefaultAccountExpiration()),
              unexpiring);

    // enabled account doesn't expire
    EXPECT_EQ(mockManager.makeAccountExpiration(true, expirationPast),
              defaultExpiration);
    EXPECT_EQ(mockManager.makeAccountExpiration(true, std::nullopt),
              defaultExpiration);
    EXPECT_EQ(mockManager.makeAccountExpiration(true, expirationFuture),
              "2100-01-01");
    EXPECT_EQ(mockManager.makeAccountExpiration(
                  true, mockManager.getDefaultAccountExpiration()),
              defaultExpiration);
    EXPECT_EQ(mockManager.makeAccountExpiration(
                  true, mockManager.getUnexpiringAccountExpiration()),
              defaultExpiration);
}

TEST_F(TestUserMgr, AccountExpirationFuture)
{
    // make enabled account to expire in 3 days
    testAccountExpirationSet(getNextUserName(), true, makeTime(3));
}

TEST_F(TestUserMgr, AccountExpirationPast)
{
    // make enabled account expired 5 days ago
    testAccountExpirationSet(getNextUserName(), true, makeTime(-5));
}

TEST_F(TestUserMgr, AccountExpirationFutureDisabled)
{
    // make disabled account to expire in 3000 days
    testAccountExpirationSet(getNextUserName(), false, makeTime(3000));
}

TEST_F(TestUserMgr, AccountExpirationPastDisabled)
{
    // make disabled account expired 10000 days ago
    testAccountExpirationSet(getNextUserName(), false, makeTime(-10000));
}

TEST_F(TestUserMgr, AccountExpirationResetEnabled)
{
    // make enabled account with account expiration in 13 days not to expire
    testAccountExpirationReset(getNextUserName(), true, makeTime(13));
}

TEST_F(TestUserMgr, AccountExpirationResetDisabled)
{
    // make disabled account to expire in 0 days, then make it not to expire
    testAccountExpirationReset(getNextUserName(), false, makeTime(0));
}

TEST_F(TestUserMgr, AccountExpirationDefault)
{
    const std::string userName = getNextUserName();
    EXPECT_CALL(mockManager,
                executeUserAccountExpiration(testing::StrEq(userName),
                                             std::numeric_limits<int>::max()))
        .Times(1);

    // create disabled user
    createLocalUser(userName, {"ssh"}, "priv-admin", false);

    auto& user = getUser(userName);
    const uint64_t defaultExpiration =
        mockManager.getDefaultAccountExpiration();

    EXPECT_EQ(defaultExpiration, user.accountExpiration(defaultExpiration));
    EXPECT_EQ(defaultExpiration, user.accountExpiration());

    // call base class function returning attribute from D-Bus,
    // check enabled state affected by account expiration
    EXPECT_TRUE(user.UsersIface::userEnabled());
}

TEST_F(TestUserMgr, AccountExpirationGet)
{
    // make account to expire in 19 days
    long expiration = makeDate(19);

    testAccountExpirationGet(getNextUserName(), expiration,
                             expiration * secondsPerDay);
}

TEST_F(TestUserMgr, AccountExpirationGetDefault)
{
    // make account not to expire
    testAccountExpirationGet(getNextUserName(), std::numeric_limits<int>::max(),
                             mockManager.getDefaultAccountExpiration());
}

TEST_F(TestUserMgr, AccountExpirationGetUnexpiring)
{
    // make account not to expire
    testAccountExpirationGet(getNextUserName(), -1,
                             mockManager.getUnexpiringAccountExpiration());
}

TEST_F(TestUserMgr, AccountExpirationChangeEnable)
{
    // check account expiration after disable enabled user
    testAccountExpirationChange(getNextUserName(), true);
}

TEST_F(TestUserMgr, AccountExpirationChangeDisable)
{
    // check account expiration after enable disabled user
    testAccountExpirationChange(getNextUserName(), false);
}

TEST(GetCSVFromVector, EmptyVectorReturnsEmptyString)
{
    EXPECT_EQ(getCSVFromVector({}), "");
}

TEST(GetCSVFromVector, ElementsAreJoinedByComma)
{
    EXPECT_EQ(getCSVFromVector(std::vector<std::string>{"123"}), "123");
    EXPECT_EQ(getCSVFromVector(std::vector<std::string>{"123", "456"}),
              "123,456");
}

TEST(RemoveStringFromCSV, WithoutDeleteStringReturnsFalse)
{
    std::string expected = "whatever,https";
    std::string str = expected;
    EXPECT_FALSE(removeStringFromCSV(str, "ssh"));
    EXPECT_EQ(str, expected);

    std::string empty;
    EXPECT_FALSE(removeStringFromCSV(empty, "ssh"));
}

TEST(RemoveStringFromCSV, WithDeleteStringReturnsTrue)
{
    std::string expected = "whatever";
    std::string str = "whatever,https";
    EXPECT_TRUE(removeStringFromCSV(str, "https"));
    EXPECT_EQ(str, expected);

    str = "https";
    EXPECT_TRUE(removeStringFromCSV(str, "https"));
    EXPECT_EQ(str, "");
}

namespace
{
inline constexpr const char* objectRootInTest = "/xyz/openbmc_project/user";

// Fake configs; referenced configs on real BMC
inline constexpr const char* rawFailLockConfig = R"(
deny=2
unlock_time=3
)";
inline constexpr const char* rawPWHistoryConfig = R"(
enforce_for_root
remember=0
)";
inline constexpr const char* rawPWQualityConfig = R"(
enforce_for_root
minlen=8
difok=0
lcredit=0
ocredit=0
dcredit=0
ucredit=0
)";
inline constexpr const char* rawLoginDefsConfig = R"(
# Maximum number of days a password may be used.
PASS_MAX_DAYS       99999
)";
} // namespace

void dumpStringToFile(const std::string& str, const std::string& filePath)
{
    std::ofstream outputFileStream;

    outputFileStream.exceptions(
        std::ofstream::failbit | std::ofstream::badbit | std::ofstream::eofbit);

    outputFileStream.open(filePath, std::ios::out);
    outputFileStream << str << "\n" << std::flush;
    outputFileStream.close();
}

void removeFile(const std::string& filePath)
{
    std::filesystem::remove(filePath);
}

class UserMgrInTest : public testing::Test, public UserMgr
{
  public:
    UserMgrInTest() : UserMgr(busInTest, objectRootInTest)
    {
        {
            tempFaillockConfigFile = tempFilePath;
            int fd = mkstemp(tempFaillockConfigFile.data());
            EXPECT_NE(-1, fd);
            EXPECT_NO_THROW(
                dumpStringToFile(rawFailLockConfig, tempFaillockConfigFile));
            if (fd != -1)
            {
                close(fd);
            }
        }

        {
            tempPWHistoryConfigFile = tempFilePath;
            int fd = mkstemp(tempPWHistoryConfigFile.data());
            EXPECT_NE(-1, fd);
            EXPECT_NO_THROW(
                dumpStringToFile(rawPWHistoryConfig, tempPWHistoryConfigFile));
            if (fd != -1)
            {
                close(fd);
            }
        }

        {
            tempPWQualityConfigFile = tempFilePath;
            int fd = mkstemp(tempPWQualityConfigFile.data());
            EXPECT_NE(-1, fd);
            EXPECT_NO_THROW(
                dumpStringToFile(rawPWQualityConfig, tempPWQualityConfigFile));
            if (fd != -1)
            {
                close(fd);
            }
        }
        {
            tempLoginDefsFile = tempFilePath;
            int fd = mkstemp(tempLoginDefsFile.data());
            EXPECT_NE(-1, fd);
            EXPECT_NO_THROW(
                dumpStringToFile(rawLoginDefsConfig, tempLoginDefsFile));
            if (fd != -1)
            {
                close(fd);
            }
        }

        // Set config files to test files
        faillockConfigFile = tempFaillockConfigFile;
        pwHistoryConfigFile = tempPWHistoryConfigFile;
        pwQualityConfigFile = tempPWQualityConfigFile;
        loginDefsFile = tempLoginDefsFile;
        loginDefsPassMaxDays = readLoginDefsPassMaxDays();

        ON_CALL(*this, executeUserAdd(
                           testing::_, testing::_, testing::_,
                           StrEq(makeAccountExpiration(true, std::nullopt))))
            .WillByDefault([this]() {
                ON_CALL(*this, isUserEnabled)
                    .WillByDefault(testing::Return(true));
            });

        ON_CALL(*this, executeUserAdd(
                           testing::_, testing::_, testing::_,
                           StrEq(makeAccountExpiration(false, std::nullopt))))
            .WillByDefault([this]() {
                ON_CALL(*this, isUserEnabled)
                    .WillByDefault(testing::Return(false));
            });

        ON_CALL(*this, executeUserDelete).WillByDefault(testing::Return());

        ON_CALL(*this, executeUserClearFailRecords)
            .WillByDefault(testing::Return());

        ON_CALL(*this, getIpmiUsersCount).WillByDefault(testing::Return(0));

        ON_CALL(*this, executeUserRename).WillByDefault(testing::Return());

        ON_CALL(*this, executeUserModify(testing::_, testing::_, testing::_))
            .WillByDefault(testing::Return());

        ON_CALL(*this,
                executeUserModifyUserEnable(testing::_, testing::Eq(true)))
            .WillByDefault([this]() {
                ON_CALL(*this, isUserEnabled)
                    .WillByDefault(testing::Return(true));
            });

        ON_CALL(*this,
                executeUserModifyUserEnable(testing::_, testing::Eq(false)))
            .WillByDefault([this]() {
                ON_CALL(*this, isUserEnabled)
                    .WillByDefault(testing::Return(false));
            });

        ON_CALL(*this, executeGroupCreation(testing::_))
            .WillByDefault(testing::Return());

        ON_CALL(*this, executeGroupDeletion(testing::_))
            .WillByDefault(testing::Return());

        ON_CALL(*this, executeGroupCreation).WillByDefault(testing::Return());

        ON_CALL(*this, executeGroupDeletion).WillByDefault(testing::Return());

        ON_CALL(*this, userPasswordExpired(testing::_, testing::_))
            .WillByDefault(testing::Return());
    }

    ~UserMgrInTest() override
    {
        EXPECT_NO_THROW(removeFile(tempFaillockConfigFile));
        EXPECT_NO_THROW(removeFile(tempPWHistoryConfigFile));
        EXPECT_NO_THROW(removeFile(tempPWQualityConfigFile));
        EXPECT_NO_THROW(removeFile(tempLoginDefsFile));
    }

    MOCK_METHOD(void, executeUserAdd,
                (const char*, const char*, bool, const char*), (override));

    MOCK_METHOD(void, executeUserDelete, (const char*), (override));

    MOCK_METHOD(void, executeUserClearFailRecords, (const char*), (override));

    MOCK_METHOD(size_t, getIpmiUsersCount, (), (override));

    MOCK_METHOD(void, executeUserRename, (const char*, const char*),
                (override));

    MOCK_METHOD(void, executeUserModify, (const char*, const char*, bool),
                (override));

    MOCK_METHOD(void, executeUserModifyUserEnable, (const char*, bool),
                (override));

    MOCK_METHOD(std::vector<std::string>, getFailedAttempt, (const char*),
                (override));

    MOCK_METHOD(void, executeGroupCreation, (const char*), (override));

    MOCK_METHOD(void, executeGroupDeletion, (const char*), (override));

    MOCK_METHOD(bool, isUserEnabled, (const std::string& userName), (override));

    MOCK_METHOD(void, getShadowData, (const std::string&, struct spwd& spwd),
                (const, override));

    MOCK_METHOD(void, executeUserPasswordExpiration,
                (const char*, const long int, const long int),
                (const, override));

    MOCK_METHOD(bool, isUserExistSystem, (const std::string& userName),
                (override));

    MOCK_METHOD(std::unique_ptr<struct SystemUserInfo>, getSystemUser,
                (const std::string& userName), (const, override));

    MOCK_METHOD(void, userPasswordExpired,
                (const std::string& userName, bool value), (override));

    MOCK_METHOD(void, executeUserAccountExpiration,
                (const char*, const long int), (const, override));

  protected:
    static constexpr auto tempFilePath = "/tmp/test-data-XXXXXX";

    static sdbusplus::bus_t busInTest;
    std::string tempFaillockConfigFile;
    std::string tempPWHistoryConfigFile;
    std::string tempPWQualityConfigFile;
    std::string tempLoginDefsFile;

    void setUpShadowCalls(const std::string& userName,
                          const std::optional<PasswordInfo>& passwordInfo,
                          const std::optional<long>& accountExpiration)
    {
        if (passwordInfo && accountExpiration)
        {
            EXPECT_CALL(*this, getShadowData(testing::StrEq(userName), _))
                .WillOnce([accountExpiration](auto, struct spwd& spwd) {
                    spwd.sp_expire = *accountExpiration;
                })
                .WillOnce([passwordInfo](auto, struct spwd& spwd) {
                    spwd.sp_lstchg = passwordInfo->lastChangeDate;
                    spwd.sp_max = passwordInfo->maxAge;
                });
        }
        else if (passwordInfo)
        {
            EXPECT_CALL(*this, getShadowData(testing::StrEq(userName), _))
                .WillOnce([passwordInfo](auto, struct spwd& spwd) {
                    spwd.sp_lstchg = passwordInfo->lastChangeDate;
                    spwd.sp_max = passwordInfo->maxAge;
                });
        }
        else if (accountExpiration)
            EXPECT_CALL(*this, getShadowData(testing::StrEq(userName), _))
                .WillOnce([accountExpiration](auto, struct spwd& spwd) {
                    spwd.sp_expire = *accountExpiration;
                });
    }

    void setUpCreateUser(
        const std::string& userName, bool enabled,
        std::optional<PasswordExpirationInfo> passwordExpiration,
        std::optional<uint64_t> accountExpiration)
    {
        EXPECT_CALL(*this, getIpmiUsersCount).WillOnce(testing::Return(0));

        std::optional<long> accountExpirationDate = std::nullopt;
        if (accountExpiration)
        {
            accountExpirationDate = *accountExpiration / secondsPerDay;
            if (accountExpiration == getDefaultAccountExpiration())
            {
                accountExpirationDate = std::numeric_limits<int>::max();
            }
            else if (accountExpiration == getUnexpiringAccountExpiration())
            {
                accountExpirationDate = -1;
            }
        }

        const std::string str =
            makeAccountExpiration(enabled, accountExpiration);
        EXPECT_CALL(*this, executeUserAdd(StrEq(userName), _, _, StrEq(str)))
            .Times(1);

        std::optional<PasswordInfo> passwordInfo;
        if (passwordExpiration)
        {
            EXPECT_CALL(*this,
                        executeUserPasswordExpiration(
                            StrEq(userName), passwordExpiration->lastChangeDate,
                            passwordExpiration->newMaxAge))
                .Times(1);

            passwordInfo = {passwordExpiration->lastChangeDate,
                            passwordExpiration->oldmaxAge};
        }
        else
        {
            EXPECT_CALL(*this,
                        executeUserPasswordExpiration(StrEq(userName), _, _))
                .Times(0);
        }

        setUpShadowCalls(userName, passwordInfo, accountExpirationDate);
    }

    void setUpGetUserInfo(const std::string& userName, bool enabled)
    {
        EXPECT_CALL(*this, isUserEnabled(userName))
            .WillOnce(testing::Return(enabled));
    }

    void setUpDeleteUser(const std::string& userName)
    {
        EXPECT_CALL(*this,
                    executeUserClearFailRecords(testing::StrEq(userName)))
            .Times(1);

        EXPECT_CALL(*this, executeUserDelete(testing::StrEq(userName)))
            .Times(1);
    }

    // Set groupsMgr and keep the D-Bus allGroups property in sync.
    void setGroupsMgr(std::vector<std::string>&& groups)
    {
        groupsMgr = std::move(groups);
        UserMgrIface::allGroups(groupsMgr);
    }
};

sdbusplus::bus_t UserMgrInTest::busInTest = sdbusplus::bus::new_default();

TEST_F(UserMgrInTest, GetPamModuleConfValueOnSuccess)
{
    std::string minlen;
    EXPECT_EQ(getPamModuleConfValue(tempPWQualityConfigFile, "minlen", minlen),
              0);
    EXPECT_EQ(minlen, "8");
    std::string deny;
    EXPECT_EQ(getPamModuleConfValue(tempFaillockConfigFile, "deny", deny), 0);
    EXPECT_EQ(deny, "2");
    std::string remember;
    EXPECT_EQ(
        getPamModuleConfValue(tempPWHistoryConfigFile, "remember", remember),
        0);
    EXPECT_EQ(remember, "0");
}

TEST_F(UserMgrInTest, SetPamModuleConfValueOnSuccess)
{
    EXPECT_EQ(setPamModuleConfValue(tempPWQualityConfigFile, "minlen", "16"),
              0);
    std::string minlen;
    EXPECT_EQ(getPamModuleConfValue(tempPWQualityConfigFile, "minlen", minlen),
              0);
    EXPECT_EQ(minlen, "16");

    EXPECT_EQ(setPamModuleConfValue(tempFaillockConfigFile, "deny", "3"), 0);
    std::string deny;
    EXPECT_EQ(getPamModuleConfValue(tempFaillockConfigFile, "deny", deny), 0);
    EXPECT_EQ(deny, "3");

    EXPECT_EQ(setPamModuleConfValue(tempPWHistoryConfigFile, "remember", "1"),
              0);
    std::string remember;
    EXPECT_EQ(
        getPamModuleConfValue(tempPWHistoryConfigFile, "remember", remember),
        0);
    EXPECT_EQ(remember, "1");
}

TEST_F(UserMgrInTest, GetPamModuleConfValueMatchesExactKey)
{
    static constexpr auto rawConfig = R"(
deny=2
root_unlock_time=111
unlock_time=3
)";

    EXPECT_NO_THROW(dumpStringToFile(rawConfig, tempFaillockConfigFile));

    std::string unlockTime;
    EXPECT_EQ(getPamModuleConfValue(tempFaillockConfigFile, "unlock_time",
                                    unlockTime),
              0);
    EXPECT_EQ(unlockTime, "3");
}

TEST_F(UserMgrInTest, SetPamModuleConfValueUpdatesOnlyExactKey)
{
    static constexpr auto rawConfig = R"(
deny=2
root_unlock_time=111
unlock_time=3
)";

    EXPECT_NO_THROW(dumpStringToFile(rawConfig, tempFaillockConfigFile));
    EXPECT_EQ(setPamModuleConfValue(tempFaillockConfigFile, "unlock_time", "9"),
              0);

    std::string unlockTime;
    EXPECT_EQ(getPamModuleConfValue(tempFaillockConfigFile, "unlock_time",
                                    unlockTime),
              0);
    EXPECT_EQ(unlockTime, "9");

    std::string rootUnlockTime;
    EXPECT_EQ(getPamModuleConfValue(tempFaillockConfigFile, "root_unlock_time",
                                    rootUnlockTime),
              0);
    EXPECT_EQ(rootUnlockTime, "111");
}

TEST_F(UserMgrInTest, SetPamModuleConfValueTempFileOnSuccess)
{
    EXPECT_EQ(setPamModuleConfValue(tempPWQualityConfigFile, "minlen", "16"),
              0);

    std::string tmpFile = tempPWQualityConfigFile + "_tmp";
    EXPECT_FALSE(std::filesystem::exists(tmpFile));

    EXPECT_EQ(setPamModuleConfValue(tempFaillockConfigFile, "deny", "3"), 0);

    tmpFile = tempFaillockConfigFile + "_tmp";
    EXPECT_FALSE(std::filesystem::exists(tmpFile));

    EXPECT_EQ(setPamModuleConfValue(tempPWHistoryConfigFile, "remember", "1"),
              0);

    tmpFile = tempPWHistoryConfigFile + "_tmp";
    EXPECT_FALSE(std::filesystem::exists(tmpFile));
}

TEST_F(UserMgrInTest, GetPamModuleConfValueOnFailure)
{
    EXPECT_NO_THROW(dumpStringToFile("whatever", tempPWQualityConfigFile));
    std::string minlen;
    EXPECT_EQ(getPamModuleConfValue(tempPWQualityConfigFile, "minlen", minlen),
              -1);

    EXPECT_NO_THROW(removeFile(tempPWQualityConfigFile));
    EXPECT_EQ(getPamModuleConfValue(tempPWQualityConfigFile, "minlen", minlen),
              -1);

    EXPECT_NO_THROW(dumpStringToFile("whatever", tempFaillockConfigFile));
    std::string deny;
    EXPECT_EQ(getPamModuleConfValue(tempFaillockConfigFile, "deny", deny), -1);

    EXPECT_NO_THROW(removeFile(tempFaillockConfigFile));
    EXPECT_EQ(getPamModuleConfValue(tempFaillockConfigFile, "deny", deny), -1);

    EXPECT_NO_THROW(dumpStringToFile("whatever", tempPWHistoryConfigFile));
    std::string remember;
    EXPECT_EQ(
        getPamModuleConfValue(tempPWHistoryConfigFile, "remember", remember),
        -1);

    EXPECT_NO_THROW(removeFile(tempPWHistoryConfigFile));
    EXPECT_EQ(
        getPamModuleConfValue(tempPWHistoryConfigFile, "remember", remember),
        -1);
}

TEST_F(UserMgrInTest, SetPamModuleConfValueOnFailure)
{
    EXPECT_NO_THROW(dumpStringToFile("whatever", tempPWQualityConfigFile));
    EXPECT_EQ(setPamModuleConfValue(tempPWQualityConfigFile, "minlen", "16"),
              -1);

    EXPECT_NO_THROW(removeFile(tempPWQualityConfigFile));
    EXPECT_EQ(setPamModuleConfValue(tempPWQualityConfigFile, "minlen", "16"),
              -1);

    EXPECT_NO_THROW(dumpStringToFile("whatever", tempFaillockConfigFile));
    EXPECT_EQ(setPamModuleConfValue(tempFaillockConfigFile, "deny", "3"), -1);

    EXPECT_NO_THROW(removeFile(tempFaillockConfigFile));
    EXPECT_EQ(setPamModuleConfValue(tempFaillockConfigFile, "deny", "3"), -1);

    EXPECT_NO_THROW(dumpStringToFile("whatever", tempPWHistoryConfigFile));
    EXPECT_EQ(setPamModuleConfValue(tempPWHistoryConfigFile, "remember", "1"),
              -1);

    EXPECT_NO_THROW(removeFile(tempPWHistoryConfigFile));
    EXPECT_EQ(setPamModuleConfValue(tempPWHistoryConfigFile, "remember", "1"),
              -1);
}

TEST_F(UserMgrInTest, SetPamModuleConfValueTempFileOnFailure)
{
    EXPECT_NO_THROW(dumpStringToFile("whatever", tempPWQualityConfigFile));
    EXPECT_EQ(setPamModuleConfValue(tempPWQualityConfigFile, "minlen", "16"),
              -1);

    std::string tmpFile = tempPWQualityConfigFile + "_tmp";
    EXPECT_FALSE(std::filesystem::exists(tmpFile));

    EXPECT_NO_THROW(removeFile(tempPWQualityConfigFile));
    EXPECT_EQ(setPamModuleConfValue(tempPWQualityConfigFile, "minlen", "16"),
              -1);

    EXPECT_FALSE(std::filesystem::exists(tmpFile));

    EXPECT_NO_THROW(dumpStringToFile("whatever", tempFaillockConfigFile));
    EXPECT_EQ(setPamModuleConfValue(tempFaillockConfigFile, "deny", "3"), -1);

    tmpFile = tempFaillockConfigFile + "_tmp";
    EXPECT_FALSE(std::filesystem::exists(tmpFile));

    EXPECT_NO_THROW(removeFile(tempFaillockConfigFile));
    EXPECT_EQ(setPamModuleConfValue(tempFaillockConfigFile, "deny", "3"), -1);

    EXPECT_FALSE(std::filesystem::exists(tmpFile));

    EXPECT_NO_THROW(dumpStringToFile("whatever", tempPWHistoryConfigFile));
    EXPECT_EQ(setPamModuleConfValue(tempPWHistoryConfigFile, "remember", "1"),
              -1);

    tmpFile = tempPWHistoryConfigFile + "_tmp";
    EXPECT_FALSE(std::filesystem::exists(tmpFile));

    EXPECT_NO_THROW(removeFile(tempPWHistoryConfigFile));
    EXPECT_EQ(setPamModuleConfValue(tempPWHistoryConfigFile, "remember", "1"),
              -1);

    EXPECT_FALSE(std::filesystem::exists(tmpFile));
}

TEST_F(UserMgrInTest, IsUserExistEmptyInputThrowsError)
{
    EXPECT_THROW(
        isUserExist(""),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
}

TEST_F(UserMgrInTest, ThrowForUserDoesNotExistThrowsError)
{
    EXPECT_THROW(throwForUserDoesNotExist("whatever"),
                 sdbusplus::xyz::openbmc_project::User::Common::Error::
                     UserNameDoesNotExist);
}

TEST_F(UserMgrInTest, ThrowForUserExistsThrowsError)
{
    EXPECT_THROW(
        throwForUserExists("root"),
        sdbusplus::xyz::openbmc_project::User::Common::Error::UserNameExists);
}

TEST_F(
    UserMgrInTest,
    ThrowForUserNameConstraintsExceedIpmiMaxUserNameLenThrowsUserNameGroupFail)
{
    std::string strWith17Chars(17, 'A');
    EXPECT_THROW(throwForUserNameConstraints(strWith17Chars, {"ipmi"}),
                 sdbusplus::xyz::openbmc_project::User::Common::Error::
                     UserNameGroupFail);
}

TEST_F(
    UserMgrInTest,
    ThrowForUserNameConstraintsExceedSystemMaxUserNameLenThrowsInvalidArgument)
{
    std::string strWith31Chars(101, 'A');
    EXPECT_THROW(
        throwForUserNameConstraints(strWith31Chars, {}),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
}

TEST_F(UserMgrInTest,
       ThrowForUserNameConstraintsRegexMismatchThrowsInvalidArgument)
{
    std::string startWithNumber = "0ABC";
    std::string startWithDisallowedCharacter = "[test";
    std::string userWithDotCharacter = "user_with.dot";
    std::string userWithSlashCharacter = "user_with/slash";
    std::string userWithColonCharacter = "user_with:colon";
    EXPECT_THROW(
        throwForUserNameConstraints(startWithNumber, {"ipmi"}),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
    EXPECT_THROW(
        throwForUserNameConstraints(startWithDisallowedCharacter, {"ipmi"}),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
    EXPECT_THROW(
        throwForUserNameConstraints(userWithDotCharacter, {"ipmi"}),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
    // Slash and colon characters should not be allowed in both IPMI and
    // non-IPMI use cases
    EXPECT_THROW(
        throwForUserNameConstraints(userWithSlashCharacter, {"ipmi"}),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
    EXPECT_THROW(
        throwForUserNameConstraints(userWithSlashCharacter, {}),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
    EXPECT_THROW(
        throwForUserNameConstraints(userWithColonCharacter, {"ipmi"}),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
    EXPECT_THROW(
        throwForUserNameConstraints(userWithColonCharacter, {}),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
}

TEST_F(UserMgrInTest, AllowNonIpmiUserWithDotCharacter)
{
    // Should allow non-IPMI users with dot character in username
    std::string userWithDotCharacter = "user_with.dot_character";
    throwForUserNameConstraints(userWithDotCharacter, {});
}

TEST_F(UserMgrInTest, UserAddNotRootFailedWithInternalFailure)
{
    EXPECT_THROW(
        UserMgr::executeUserAdd("user0", "ipmi,ssh", true, ""),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
}

TEST_F(UserMgrInTest, UserDeleteNotRootFailedWithInternalFailure)
{
    EXPECT_THROW(
        UserMgr::executeUserDelete("user0"),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
}

TEST_F(UserMgrInTest,
       ThrowForMaxGrpUserCountThrowsNoResourceWhenIpmiUserExceedLimit)
{
    EXPECT_CALL(*this, getIpmiUsersCount()).WillOnce(Return(ipmiMaxUsers));
    EXPECT_THROW(
        throwForMaxGrpUserCount({"ipmi"}),
        sdbusplus::xyz::openbmc_project::User::Common::Error::NoResource);
}

TEST_F(UserMgrInTest, CreateUserThrowsInternalFailureWhenExecuteUserAddFails)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    std::string username = "whatever";
    EXPECT_CALL(*this,
                executeUserAdd(_, _, _, testing::Matcher<const char*>(_)))
        .WillOnce(testing::Throw(
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure()));
    EXPECT_CALL(*this, isUserExistSystem(testing::StrEq(username)))
        .WillOnce(Return(false))
        .WillOnce(Return(false));
    EXPECT_THROW(
        createUser(username, {"redfish"}, "priv-user", true),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
    EXPECT_FALSE(isUserExist(username));
}

TEST_F(UserMgrInTest,
       CreateUserThrowsInternalFailureWhenExecuteUserAddPartiallyFails)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    std::string username = "whatever";
    EXPECT_CALL(*this, executeUserAdd)
        .WillOnce(testing::Throw(
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure()));
    EXPECT_CALL(*this, isUserExistSystem(testing::StrEq(username)))
        .WillOnce(Return(false))
        .WillOnce(Return(true));
    EXPECT_CALL(*this, executeUserDelete(testing::StrEq(username)))
        .WillOnce(testing::DoDefault());
    EXPECT_THROW(
        createUser(username, {"redfish"}, "priv-user", true),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
    EXPECT_FALSE(isUserExist(username));
}

TEST_F(UserMgrInTest, DeleteUserThrowsInternalFailureWhenExecuteUserDeleteFails)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    std::string username = "user";
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"redfish", "ssh"}, "priv-user", true));
    EXPECT_CALL(*this, executeUserDelete(testing::StrEq(username)))
        .WillOnce(testing::Throw(
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure()))
        .WillOnce(testing::DoDefault());
    EXPECT_CALL(*this, isUserExistSystem(testing::StrEq(username)))
        .WillOnce(Return(true)); // delete legitimately failed

    EXPECT_THROW(
        deleteUser(username),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
    EXPECT_TRUE(isUserExist(username));
    EXPECT_NO_THROW(UserMgr::deleteUser(username));
}

TEST_F(UserMgrInTest, DeleteUserSuccessWhenExecuteUserSucceedsWithError)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    std::string username = "user";
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"redfish", "ssh"}, "priv-user", true));
    EXPECT_CALL(*this, executeUserDelete(testing::StrEq(username)))
        .WillOnce(testing::Throw(
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure()));
    EXPECT_CALL(*this, isUserExistSystem(testing::StrEq(username)))
        .WillOnce(Return(false)); // delete partly failed

    EXPECT_NO_THROW(deleteUser(username));
    EXPECT_FALSE(isUserExist(username));
}

TEST_F(UserMgrInTest,
       DeleteUserSucceedsEvenWhenExecuteUserClearFailRecordsFails)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    const char* username = "user";
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"redfish", "ssh"}, "priv-user", true));

    // fail-record clear fails — should only warn, not abort
    EXPECT_CALL(*this, executeUserClearFailRecords(testing::StrEq(username)))
        .WillOnce(testing::Throw(
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure()));

    // delete must still be called and succeed
    EXPECT_CALL(*this, executeUserDelete(testing::StrEq(username))).Times(1);

    // user should be gone
    EXPECT_NO_THROW(deleteUser(username));
    EXPECT_FALSE(isUserExist(username));
}

TEST_F(UserMgrInTest, DeleteUserThrowsNotAllowedWhenUidZero)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    const std::string username = "sysadmin";
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"redfish", "ssh"}, "priv-admin", true));

    // Return uid 1000 for cleanup
    EXPECT_CALL(*this, getSystemUser(testing::StrEq(username)))
        .WillOnce([]() {
            auto info = std::make_unique<struct SystemUserInfo>();
            info->pwd.pw_uid = 0;
            return info;
        })
        .WillOnce([]() {
            auto info = std::make_unique<struct SystemUserInfo>();
            info->pwd.pw_uid = 1000;
            return info;
        });

    EXPECT_THROW(deleteUser(username), NotAllowed);
    EXPECT_TRUE(isUserExist(username));
    EXPECT_NO_THROW(UserMgr::deleteUser(username));
}

TEST_F(UserMgrInTest, DeleteUserDoesNotThrowNotAllowedWhenUidNonZero)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    const std::string username = "regularuser";
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"redfish", "ssh"}, "priv-user", true));
    EXPECT_CALL(*this, getSystemUser(testing::StrEq(username))).WillOnce([]() {
        auto info = std::make_unique<struct SystemUserInfo>();
        info->pwd.pw_uid = 1000;
        return info;
    });

    EXPECT_NO_THROW(deleteUser(username));
    EXPECT_FALSE(isUserExist(username));
}

TEST_F(UserMgrInTest, ThrowForInvalidPrivilegeThrowsWhenPrivilegeIsInvalid)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    EXPECT_THROW(
        throwForInvalidPrivilege("whatever"),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
}

TEST_F(UserMgrInTest, ThrowForInvalidPrivilegeThrowsWhenPrivilegeIsEmpty)
{
    EXPECT_THROW(
        throwForInvalidPrivilege(""),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
}

TEST_F(UserMgrInTest, ThrowForInvalidPrivilegeNoThrowWhenPrivilegeIsValid)
{
    EXPECT_NO_THROW(throwForInvalidPrivilege("priv-admin"));
    EXPECT_NO_THROW(throwForInvalidPrivilege("priv-operator"));
    EXPECT_NO_THROW(throwForInvalidPrivilege("priv-user"));
}

TEST_F(UserMgrInTest, ThrowForInvalidGroupsThrowsWhenGroupIsInvalid)
{
    setGroupsMgr({"redfish", "ssh"});
    EXPECT_THROW(
        throwForInvalidGroups({"whatever"}),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
    // "ipmi" is not in groupsMgr on this simulated image also invalid
    EXPECT_THROW(
        throwForInvalidGroups({"ipmi"}),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
}

TEST_F(UserMgrInTest, ThrowForInvalidGroupsNoThrowWhenGroupIsValid)
{
    // Simulate a fully installed image all four predefined groups present
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    EXPECT_NO_THROW(throwForInvalidGroups({"ipmi"}));
    EXPECT_NO_THROW(throwForInvalidGroups({"ssh"}));
    EXPECT_NO_THROW(throwForInvalidGroups({"redfish"}));
    EXPECT_NO_THROW(throwForInvalidGroups({"hostconsole"}));
}

TEST_F(UserMgrInTest, ThrowForInvalidGroupsNoThrowWhenGroupIsValidNoIpmi)
{
    // Simulate a no IPMI image
    setGroupsMgr({"redfish", "ssh", "hostconsole"});
    EXPECT_NO_THROW(throwForInvalidGroups({"ssh"}));
    EXPECT_NO_THROW(throwForInvalidGroups({"redfish"}));
    EXPECT_NO_THROW(throwForInvalidGroups({"hostconsole"}));
    EXPECT_THROW(
        throwForInvalidGroups({"ipmi"}),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
}

TEST_F(UserMgrInTest, RenameUserOnSuccess)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    std::string username = "user001";
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"redfish", "ssh"}, "priv-user", true));
    std::string newUsername = "user002";

    EXPECT_NO_THROW(UserMgr::renameUser(username, newUsername));

    // old username doesn't exist
    EXPECT_THROW(getUserInfo(username),
                 sdbusplus::xyz::openbmc_project::User::Common::Error::
                     UserNameDoesNotExist);

    UserInfoMap userInfo = getUserInfo(newUsername);
    EXPECT_EQ(std::get<Privilege>(userInfo["UserPrivilege"]), "priv-user");
    EXPECT_THAT(std::get<GroupList>(userInfo["UserGroups"]),
                testing::UnorderedElementsAre("redfish", "ssh"));
    EXPECT_EQ(std::get<UserEnabled>(userInfo["UserEnabled"]), true);

    EXPECT_NO_THROW(UserMgr::deleteUser(newUsername));
}

TEST_F(UserMgrInTest, RenameUserThrowsInternalFailureIfExecuteUserModifyFails)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    std::string username = "user001";
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"redfish", "ssh"}, "priv-user", true));
    std::string newUsername = "user002";

    EXPECT_CALL(*this, executeUserRename(testing::StrEq(username),
                                         testing::StrEq(newUsername)))
        .WillOnce(testing::Throw(
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure()));
    EXPECT_CALL(*this, isUserExistSystem(testing::StrEq(newUsername)))
        .WillOnce(Return(false))
        .WillOnce(Return(false));
    EXPECT_THROW(
        UserMgr::renameUser(username, newUsername),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);

    // The original user is unchanged
    UserInfoMap userInfo = getUserInfo(username);
    EXPECT_EQ(std::get<Privilege>(userInfo["UserPrivilege"]), "priv-user");
    EXPECT_THAT(std::get<GroupList>(userInfo["UserGroups"]),
                testing::UnorderedElementsAre("redfish", "ssh"));
    EXPECT_EQ(std::get<UserEnabled>(userInfo["UserEnabled"]), true);

    EXPECT_NO_THROW(UserMgr::deleteUser(username));
}

TEST_F(UserMgrInTest,
       RenameUserThrowsInternalFailureIfExecuteUserModifyPartiallyFails)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    std::string username = "user001";
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"redfish", "ssh"}, "priv-user", true));
    std::string newUsername = "user002";

    EXPECT_CALL(*this, executeUserRename(testing::StrEq(username),
                                         testing::StrEq(newUsername)))
        .WillOnce(testing::Throw(
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure()));
    EXPECT_CALL(*this, isUserExistSystem(testing::StrEq(newUsername)))
        .WillOnce(Return(false))
        .WillOnce(Return(true));
    EXPECT_THROW(
        UserMgr::renameUser(username, newUsername),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);

    // The original user is updated
    UserInfoMap userInfo = getUserInfo(newUsername);
    EXPECT_EQ(std::get<Privilege>(userInfo["UserPrivilege"]), "priv-user");
    EXPECT_THAT(std::get<GroupList>(userInfo["UserGroups"]),
                testing::UnorderedElementsAre("redfish", "ssh"));
    EXPECT_EQ(std::get<UserEnabled>(userInfo["UserEnabled"]), true);

    EXPECT_NO_THROW(UserMgr::deleteUser(newUsername));
}

TEST_F(UserMgrInTest, DefaultUserModifyFailedWithInternalFailure)
{
    EXPECT_THROW(
        UserMgr::executeUserRename("user0", "user1"),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
    EXPECT_THROW(
        UserMgr::executeUserModify("user0", "ssh", true),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
}

TEST_F(UserMgrInTest, UpdateGroupsAndPrivOnSuccess)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    std::string username = "user001";
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"redfish", "ssh"}, "priv-user", true));
    EXPECT_NO_THROW(
        updateGroupsAndPriv(username, {"ipmi", "ssh"}, "priv-admin"));
    UserInfoMap userInfo = getUserInfo(username);
    EXPECT_EQ(std::get<Privilege>(userInfo["UserPrivilege"]), "priv-admin");
    EXPECT_THAT(std::get<GroupList>(userInfo["UserGroups"]),
                testing::UnorderedElementsAre("ipmi", "ssh"));
    EXPECT_EQ(std::get<UserEnabled>(userInfo["UserEnabled"]), true);
    EXPECT_NO_THROW(UserMgr::deleteUser(username));
}

TEST_F(UserMgrInTest,
       UpdateGroupsAndPrivThrowsInternalFailureIfExecuteUserModifyFail)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    std::string username = "user001";
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"redfish", "ssh"}, "priv-user", true));
    EXPECT_CALL(*this, executeUserModify(testing::StrEq(username), testing::_,
                                         testing::_))
        .WillOnce(testing::Throw(
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure()));
    EXPECT_THROW(
        updateGroupsAndPriv(username, {"ipmi", "ssh"}, "priv-admin"),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
    EXPECT_NO_THROW(UserMgr::deleteUser(username));
}

TEST_F(UserMgrInTest, MinPasswordLengthReturnsIfValueIsTheSame)
{
    initializeAccountPolicy();
    EXPECT_EQ(AccountPolicyIface::minPasswordLength(), 8);
    UserMgr::minPasswordLength(8);
    EXPECT_EQ(AccountPolicyIface::minPasswordLength(), 8);
}

TEST_F(UserMgrInTest,
       MinPasswordLengthRejectsTooShortPasswordWithInvalidArgument)
{
    initializeAccountPolicy();
    EXPECT_EQ(AccountPolicyIface::minPasswordLength(), 8);
    EXPECT_THROW(
        UserMgr::minPasswordLength(minPasswdLength - 1),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
    EXPECT_EQ(AccountPolicyIface::minPasswordLength(), 8);
}

TEST_F(UserMgrInTest, MinPasswordLengthOnSuccess)
{
    initializeAccountPolicy();
    EXPECT_EQ(AccountPolicyIface::minPasswordLength(), 8);
    UserMgr::minPasswordLength(16);
    EXPECT_EQ(AccountPolicyIface::minPasswordLength(), 16);
}

TEST_F(UserMgrInTest, MinPasswordLengthOnFailure)
{
    EXPECT_NO_THROW(dumpStringToFile("whatever", tempPWQualityConfigFile));
    initializeAccountPolicy();
    EXPECT_EQ(AccountPolicyIface::minPasswordLength(), 8);
    EXPECT_THROW(
        UserMgr::minPasswordLength(16),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
    EXPECT_EQ(AccountPolicyIface::minPasswordLength(), 8);
}

TEST_F(UserMgrInTest, MinPasswordLengthGreaterThanMaxPasswordLength)
{
    initializeAccountPolicy();

    EXPECT_EQ(AccountPolicyIface::minPasswordLength(), 8);
    EXPECT_THROW(
        UserMgr::minPasswordLength(maxPasswdLength + 1),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
    EXPECT_EQ(AccountPolicyIface::minPasswordLength(), 8);
}

TEST_F(UserMgrInTest, RememberOldPasswordTimesReturnsIfValueIsTheSame)
{
    initializeAccountPolicy();
    EXPECT_EQ(AccountPolicyIface::rememberOldPasswordTimes(), 0);
    UserMgr::rememberOldPasswordTimes(8);
    EXPECT_EQ(AccountPolicyIface::rememberOldPasswordTimes(), 8);
    UserMgr::rememberOldPasswordTimes(8);
    EXPECT_EQ(AccountPolicyIface::rememberOldPasswordTimes(), 8);
}

TEST_F(UserMgrInTest, RememberOldPasswordTimesOnSuccess)
{
    initializeAccountPolicy();
    EXPECT_EQ(AccountPolicyIface::rememberOldPasswordTimes(), 0);
    UserMgr::rememberOldPasswordTimes(16);
    EXPECT_EQ(AccountPolicyIface::rememberOldPasswordTimes(), 16);
}

TEST_F(UserMgrInTest, RememberOldPasswordTimesOnFailure)
{
    EXPECT_NO_THROW(dumpStringToFile("whatever", tempPWHistoryConfigFile));
    initializeAccountPolicy();
    EXPECT_EQ(AccountPolicyIface::rememberOldPasswordTimes(), 0);
    EXPECT_THROW(
        UserMgr::rememberOldPasswordTimes(16),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
    EXPECT_EQ(AccountPolicyIface::rememberOldPasswordTimes(), 0);
}

TEST_F(UserMgrInTest, MaxLoginAttemptBeforeLockoutReturnsIfValueIsTheSame)
{
    initializeAccountPolicy();
    EXPECT_EQ(AccountPolicyIface::maxLoginAttemptBeforeLockout(), 2);
    UserMgr::maxLoginAttemptBeforeLockout(2);
    EXPECT_EQ(AccountPolicyIface::maxLoginAttemptBeforeLockout(), 2);
}

TEST_F(UserMgrInTest, MaxLoginAttemptBeforeLockoutOnSuccess)
{
    initializeAccountPolicy();
    EXPECT_EQ(AccountPolicyIface::maxLoginAttemptBeforeLockout(), 2);
    UserMgr::maxLoginAttemptBeforeLockout(16);
    EXPECT_EQ(AccountPolicyIface::maxLoginAttemptBeforeLockout(), 16);
}

TEST_F(UserMgrInTest, MaxLoginAttemptBeforeLockoutOnFailure)
{
    initializeAccountPolicy();
    EXPECT_NO_THROW(dumpStringToFile("whatever", tempFaillockConfigFile));
    EXPECT_THROW(
        UserMgr::maxLoginAttemptBeforeLockout(16),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
    EXPECT_EQ(AccountPolicyIface::maxLoginAttemptBeforeLockout(), 2);
}

TEST_F(UserMgrInTest, AccountUnlockTimeoutReturnsIfValueIsTheSame)
{
    initializeAccountPolicy();
    EXPECT_EQ(AccountPolicyIface::accountUnlockTimeout(), 3);
    UserMgr::accountUnlockTimeout(3);
    EXPECT_EQ(AccountPolicyIface::accountUnlockTimeout(), 3);
}

TEST_F(UserMgrInTest, AccountUnlockTimeoutOnSuccess)
{
    initializeAccountPolicy();
    EXPECT_EQ(AccountPolicyIface::accountUnlockTimeout(), 3);
    UserMgr::accountUnlockTimeout(16);
    EXPECT_EQ(AccountPolicyIface::accountUnlockTimeout(), 16);
}

TEST_F(UserMgrInTest, AccountUnlockTimeoutOnFailure)
{
    initializeAccountPolicy();
    EXPECT_NO_THROW(dumpStringToFile("whatever", tempFaillockConfigFile));
    EXPECT_THROW(
        UserMgr::accountUnlockTimeout(16),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
    EXPECT_EQ(AccountPolicyIface::accountUnlockTimeout(), 3);
}

TEST_F(UserMgrInTest, UserEnableOnSuccess)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    std::string username = "user001";
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"redfish", "ssh"}, "priv-user", true));
    UserInfoMap userInfo = getUserInfo(username);
    EXPECT_EQ(std::get<UserEnabled>(userInfo["UserEnabled"]), true);

    EXPECT_NO_THROW(userEnable(username, false));

    userInfo = getUserInfo(username);
    EXPECT_EQ(std::get<UserEnabled>(userInfo["UserEnabled"]), false);

    EXPECT_NO_THROW(UserMgr::deleteUser(username));
}

TEST_F(UserMgrInTest, CreateDeleteUserSuccessForHostConsole)
{
    setGroupsMgr({"hostconsole"});
    std::string username = "user001";
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"hostconsole"}, "priv-user", true));
    EXPECT_NO_THROW(UserMgr::deleteUser(username));
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"hostconsole"}, "priv-admin", true));
    EXPECT_NO_THROW(UserMgr::deleteUser(username));
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"hostconsole"}, "priv-operator", true));
    EXPECT_NO_THROW(UserMgr::deleteUser(username));
}

TEST_F(UserMgrInTest, UserEnableThrowsInternalFailureIfExecuteUserModifyFail)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    std::string username = "user001";
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"redfish", "ssh"}, "priv-user", true));
    UserInfoMap userInfo = getUserInfo(username);
    EXPECT_EQ(std::get<UserEnabled>(userInfo["UserEnabled"]), true);

    EXPECT_CALL(*this, executeUserModifyUserEnable(testing::StrEq(username),
                                                   testing::Eq(false)))
        .WillOnce(testing::Throw(
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure()));
    EXPECT_THROW(
        userEnable(username, false),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);

    userInfo = getUserInfo(username);
    // Stay unchanged
    EXPECT_EQ(std::get<UserEnabled>(userInfo["UserEnabled"]), true);

    EXPECT_NO_THROW(UserMgr::deleteUser(username));
}

TEST_F(
    UserMgrInTest,
    UserLockedForFailedAttemptReturnsFalseIfMaxLoginAttemptBeforeLockoutIsZero)
{
    EXPECT_FALSE(userLockedForFailedAttempt("whatever"));
}

TEST_F(UserMgrInTest, UserLockedForFailedAttemptZeroFailuresReturnsFalse)
{
    std::string username = "user001";
    initializeAccountPolicy();
    // Example output from BMC
    // root:~# faillock --user root
    // root:
    // When   Type   Source   Valid
    std::vector<std::string> output = {"whatever",
                                       "When   Type   Source   Valid"};
    EXPECT_CALL(*this, getFailedAttempt(testing::StrEq(username.c_str())))
        .WillOnce(testing::Return(output));

    EXPECT_FALSE(userLockedForFailedAttempt(username));
}

TEST_F(UserMgrInTest, UserLockedForFailedAttemptFailIfGetFailedAttemptFail)
{
    std::string username = "user001";
    initializeAccountPolicy();
    EXPECT_CALL(*this, getFailedAttempt(testing::StrEq(username.c_str())))
        .WillOnce(testing::Throw(
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure()));

    EXPECT_THROW(
        userLockedForFailedAttempt(username),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
}

TEST_F(UserMgrInTest,
       UserLockedForFailedAttemptThrowsInternalFailureIfWrongDateFormat)
{
    std::string username = "user001";
    initializeAccountPolicy();

    // Choose a date in the past.
    std::vector<std::string> output = {"whatever",
                                       "10/24/2002 00:00:00 type source V"};
    EXPECT_CALL(*this, getFailedAttempt(testing::StrEq(username.c_str())))
        .WillOnce(testing::Return(output));

    EXPECT_THROW(
        userLockedForFailedAttempt(username),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
}

TEST_F(UserMgrInTest,
       UserLockedForFailedAttemptReturnsFalseIfLastFailTimeHasTimedOut)
{
    std::string username = "user001";
    initializeAccountPolicy();

    // Choose a date in the past.
    std::vector<std::string> output = {"whatever",
                                       "2002-10-24 00:00:00 type source V"};
    EXPECT_CALL(*this, getFailedAttempt(testing::StrEq(username.c_str())))
        .WillOnce(testing::Return(output));

    EXPECT_EQ(userLockedForFailedAttempt(username), false);
}

TEST_F(UserMgrInTest, CheckAndThrowForDisallowedGroupCreationOnSuccess)
{
    // Base Redfish Roles
    EXPECT_NO_THROW(
        checkAndThrowForDisallowedGroupCreation("openbmc_rfr_Administrator"));
    EXPECT_NO_THROW(
        checkAndThrowForDisallowedGroupCreation("openbmc_rfr_Operator"));
    EXPECT_NO_THROW(
        checkAndThrowForDisallowedGroupCreation("openbmc_rfr_ReadOnly"));
    // Base Redfish Privileges
    EXPECT_NO_THROW(
        checkAndThrowForDisallowedGroupCreation("openbmc_rfp_Login"));
    EXPECT_NO_THROW(checkAndThrowForDisallowedGroupCreation(
        "openbmc_rfp_ConfigureManager"));
    EXPECT_NO_THROW(
        checkAndThrowForDisallowedGroupCreation("openbmc_rfp_ConfigureUsers"));
    EXPECT_NO_THROW(
        checkAndThrowForDisallowedGroupCreation("openbmc_rfp_ConfigureSelf"));
    EXPECT_NO_THROW(checkAndThrowForDisallowedGroupCreation(
        "openbmc_rfp_ConfigureComponents"));
    // OEM Redfish Roles
    EXPECT_NO_THROW(
        checkAndThrowForDisallowedGroupCreation("openbmc_orfr_PowerService"));
    // OEM Redfish Privileges
    EXPECT_NO_THROW(
        checkAndThrowForDisallowedGroupCreation("openbmc_orfp_PowerService"));
}

TEST_F(UserMgrInTest,
       CheckAndThrowForDisallowedGroupCreationThrowsIfGroupNameTooLong)
{
    std::string groupName(maxSystemGroupNameLength + 1, 'A');
    EXPECT_THROW(
        checkAndThrowForDisallowedGroupCreation(groupName),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
}

TEST_F(
    UserMgrInTest,
    CheckAndThrowForDisallowedGroupCreationThrowsIfGroupNameHasDisallowedCharacters)
{
    EXPECT_THROW(
        checkAndThrowForDisallowedGroupCreation("openbmc_rfp_?owerService"),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
    EXPECT_THROW(
        checkAndThrowForDisallowedGroupCreation("openbmc_rfp_-owerService"),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
}

TEST_F(
    UserMgrInTest,
    CheckAndThrowForDisallowedGroupCreationThrowsIfGroupNameHasDisallowedPrefix)
{
    EXPECT_THROW(
        checkAndThrowForDisallowedGroupCreation("google_rfp_"),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
    EXPECT_THROW(
        checkAndThrowForDisallowedGroupCreation("com_rfp_"),
        sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
}

TEST_F(UserMgrInTest, CheckAndThrowForMaxGroupCountOnSuccess)
{
    setGroupsMgr({PREDEFINED_GROUPS});
    const size_t predefGroupCount = groupsMgr.size();

    EXPECT_THAT(allGroups().size(), predefGroupCount);
    for (size_t i = 0; i < maxSystemGroupCount - predefGroupCount; ++i)
    {
        std::string groupName = "openbmc_rfr_role";
        groupName += std::to_string(i);
        EXPECT_NO_THROW(createGroup(groupName));
    }
    EXPECT_THROW(
        createGroup("openbmc_rfr_AnotherRole"),
        sdbusplus::xyz::openbmc_project::User::Common::Error::NoResource);
    for (size_t i = 0; i < maxSystemGroupCount - predefGroupCount; ++i)
    {
        std::string groupName = "openbmc_rfr_role";
        groupName += std::to_string(i);
        EXPECT_NO_THROW(deleteGroup(groupName));
    }
}

TEST_F(UserMgrInTest, CheckAndThrowForGroupExist)
{
    std::string groupName = "openbmc_rfr_role";
    EXPECT_NO_THROW(createGroup(groupName));
    EXPECT_THROW(
        createGroup(groupName),
        sdbusplus::xyz::openbmc_project::User::Common::Error::GroupNameExists);
    EXPECT_NO_THROW(deleteGroup(groupName));
}

TEST_F(UserMgrInTest, AllGroupsReflectsInstalledGroups)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    EXPECT_THAT(allGroups(), testing::UnorderedElementsAre(
                                 "redfish", "ipmi", "ssh", "hostconsole"));
}

TEST_F(UserMgrInTest, AddGroupThrowsIfPreDefinedGroupAdd)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    EXPECT_THROW(
        createGroup("ipmi"),
        sdbusplus::xyz::openbmc_project::User::Common::Error::GroupNameExists);
    EXPECT_THROW(
        createGroup("redfish"),
        sdbusplus::xyz::openbmc_project::User::Common::Error::GroupNameExists);
    EXPECT_THROW(
        createGroup("ssh"),
        sdbusplus::xyz::openbmc_project::User::Common::Error::GroupNameExists);
    EXPECT_THROW(
        createGroup("hostconsole"),
        sdbusplus::xyz::openbmc_project::User::Common::Error::GroupNameExists);
}

TEST_F(UserMgrInTest, DeleteGroupThrowsIfGroupIsNotAllowedToChange)
{
    std::vector<std::string> allGroups = {PREDEFINED_GROUPS};
    for (const auto& group : allGroups)
    {
        EXPECT_THROW(
            deleteGroup(group),
            sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument);
    }
}

TEST_F(UserMgrInTest,
       CreateGroupThrowsInternalFailureWhenExecuteGroupCreateFails)
{
    EXPECT_CALL(*this, executeGroupCreation)
        .WillOnce(testing::Throw(
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure()));
    EXPECT_THROW(
        createGroup("openbmc_rfr_role1"),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
}

TEST_F(UserMgrInTest,
       DeleteGroupThrowsInternalFailureWhenExecuteGroupDeleteFails)
{
    std::string groupName = "openbmc_rfr_role1";
    EXPECT_NO_THROW(UserMgr::createGroup(groupName));
    EXPECT_CALL(*this, executeGroupDeletion(testing::StrEq(groupName)))
        .WillOnce(testing::Throw(
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure()))
        .WillOnce(testing::DoDefault());

    EXPECT_THROW(
        deleteGroup(groupName),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);
    EXPECT_NO_THROW(UserMgr::deleteGroup(groupName));
}

TEST_F(UserMgrInTest, CheckAndThrowForGroupNotExist)
{
    EXPECT_THROW(deleteGroup("whatever"),
                 sdbusplus::xyz::openbmc_project::User::Common::Error::
                     GroupNameDoesNotExist);
}

TEST_F(UserMgrInTest, OnlyReturnsPredefinedGroups)
{
    EXPECT_THAT(UserMgr::readAllGroupsOnSystem(),
                testing::UnorderedElementsAre(PREDEFINED_GROUPS));
}

TEST_F(UserMgrInTest, CreateUser2)
{
    const std::string userName = getNextUserName();
    const bool enabled = true;
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});

    // last password change date is today
    // old maximum password age is 5000
    // set password expiration in 3 days
    PasswordExpirationInfo info;
    fillPasswordExpiration(0, 5000, 3, info);

    // set account expiration in 123 days
    const uint64_t accountExpiration = makeDate(123) * secondsPerDay;

    setUpCreateUser(userName, enabled, info, accountExpiration);
    setUpGetUserInfo(userName, enabled);
    setUpDeleteUser(userName);

    std::vector<std::string> groups = {"redfish", "ssh"};

    UserCreateMap props;
    props[UserProperty::GroupNames] = std::move(groups);
    props[UserProperty::Privilege] = "priv-user";
    props[UserProperty::Enabled] = enabled;
    props[UserProperty::PasswordExpiration] = info.passwordExpiration;
    props[UserProperty::AccountExpiration] = accountExpiration;

    EXPECT_NO_THROW(UserMgr::createUser2(userName, props));

    UserInfoMap userInfo = getUserInfo(userName);
    EXPECT_EQ(std::get<Expiration>(userInfo["PasswordExpiration"]),
              info.passwordExpiration);
    EXPECT_EQ(std::get<Expiration>(userInfo["AccountExpiration"]),
              accountExpiration);

    EXPECT_NO_THROW(UserMgr::deleteUser(userName));
}

TEST_F(UserMgrInTest, CreateUser2WithoutPasswordExpiration)
{
    const std::string userName = getNextUserName();
    const bool enabled = true;
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});

    setUpCreateUser(userName, enabled, std::nullopt, 0);
    setUpGetUserInfo(userName, enabled);
    setUpDeleteUser(userName);

    std::vector<std::string> groups = {"redfish", "ssh"};

    UserCreateMap props;
    props[UserProperty::GroupNames] = std::move(groups);
    props[UserProperty::Privilege] = "priv-user";
    props[UserProperty::Enabled] = enabled;

    EXPECT_NO_THROW(UserMgr::createUser2(userName, props));

    UserInfoMap userInfo = getUserInfo(userName);
    EXPECT_EQ(std::get<Expiration>(userInfo["PasswordExpiration"]),
              getDefaultPasswordExpiration());

    EXPECT_NO_THROW(UserMgr::deleteUser(userName));
}

TEST_F(UserMgrInTest, CreateUser2PasswordExpirationNotSet)
{
    using namespace std::chrono;

    const std::string userName = getNextUserName();
    const bool enabled = true;
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});

    setUpCreateUser(userName, enabled, std::nullopt, 0);
    setUpGetUserInfo(userName, enabled);
    setUpDeleteUser(userName);

    constexpr auto passwordExpiration = getDefaultPasswordExpiration();

    std::vector<std::string> groups = {"redfish", "ssh"};

    UserCreateMap props;
    props[UserProperty::GroupNames] = std::move(groups);
    props[UserProperty::Privilege] = "priv-user";
    props[UserProperty::Enabled] = enabled;
    props[UserProperty::PasswordExpiration] = passwordExpiration;

    EXPECT_NO_THROW(UserMgr::createUser2(userName, props));

    UserInfoMap userInfo = getUserInfo(userName);
    EXPECT_EQ(std::get<Expiration>(userInfo["PasswordExpiration"]),
              passwordExpiration);

    EXPECT_NO_THROW(UserMgr::deleteUser(userName));
}

TEST_F(UserMgrInTest, CreateUser2Default)
{
    using namespace std::chrono;

    const std::string userName = getNextUserName();
    const bool enabled = true;
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});

    // old password age is 99999 (default)
    // password does not expire
    PasswordExpirationInfo info;
    fillPasswordExpiration(0, 99999, 0, info);
    info.newMaxAge = getUnexpiringPasswordAge();
    info.passwordExpiration = getUnexpiringPasswordTime();

    // account does not expire
    constexpr uint64_t accountExpiration = getDefaultAccountExpiration();

    setUpCreateUser(userName, enabled, info, accountExpiration);

    setUpGetUserInfo(userName, enabled);
    setUpDeleteUser(userName);

    std::vector<std::string> groups = {"redfish", "ssh"};

    UserCreateMap props;
    props[UserProperty::GroupNames] = std::move(groups);
    props[UserProperty::Privilege] = "priv-user";
    props[UserProperty::Enabled] = enabled;
    props[UserProperty::PasswordExpiration] = info.passwordExpiration;
    props[UserProperty::AccountExpiration] = accountExpiration;

    EXPECT_NO_THROW(UserMgr::createUser2(userName, props));

    UserInfoMap userInfo = getUserInfo(userName);
    EXPECT_EQ(std::get<Expiration>(userInfo["PasswordExpiration"]),
              info.passwordExpiration);
    EXPECT_EQ(std::get<Expiration>(userInfo["AccountExpiration"]),
              accountExpiration);

    EXPECT_NO_THROW(UserMgr::deleteUser(userName));
}

TEST_F(UserMgrInTest, CreateUser2Rename)
{
    const std::string userName = getNextUserName();
    const std::string newUserName = getNextUserName();
    const bool enabled = true;
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});

    // last password change date is 7 days ago
    // old maximum password age is 15
    // set password expiration in 5 days
    PasswordExpirationInfo info;
    fillPasswordExpiration(7, 15, 5, info);

    // set account expiration in 11 days
    const uint64_t accountExpiration = makeDate(11) * secondsPerDay;

    setUpCreateUser(userName, enabled, info, accountExpiration);
    setUpGetUserInfo(newUserName, enabled);
    setUpDeleteUser(newUserName);

    EXPECT_CALL(*this, isUserEnabled(userName))
        .WillOnce(testing::Return(enabled));

    EXPECT_CALL(*this, executeUserRename(testing::StrEq(userName),
                                         testing::StrEq(newUserName)))
        .Times(1);

    std::vector<std::string> groups = {"redfish", "ssh"};

    UserCreateMap props;
    props[UserProperty::GroupNames] = std::move(groups);
    props[UserProperty::Privilege] = "priv-user";
    props[UserProperty::Enabled] = enabled;
    props[UserProperty::PasswordExpiration] = info.passwordExpiration;
    props[UserProperty::AccountExpiration] = accountExpiration;

    EXPECT_NO_THROW(UserMgr::createUser2(userName, props));

    EXPECT_NO_THROW(UserMgr::renameUser(userName, newUserName));

    UserInfoMap userInfo = getUserInfo(newUserName);
    EXPECT_EQ(std::get<Expiration>(userInfo["PasswordExpiration"]),
              info.passwordExpiration);
    EXPECT_EQ(std::get<Expiration>(userInfo["AccountExpiration"]),
              accountExpiration);

    EXPECT_NO_THROW(UserMgr::deleteUser(newUserName));
}

TEST_F(UserMgrInTest, CreateUser2PasswordExpirationFail)
{
    using namespace std::chrono;

    const std::string userName = getNextUserName();
    const bool enabled = true;
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});

    setUpCreateUser(userName, enabled, std::nullopt, std::nullopt);

    EXPECT_CALL(*this, getShadowData(testing::StrEq(userName), _))
        .WillOnce([](auto, struct spwd& spwd) { spwd.sp_expire = -1; })
        .WillOnce([]() {
            throw sdbusplus::xyz::openbmc_project::Common::Error::
                InternalFailure();
        });

    setUpDeleteUser(userName);

    std::vector<std::string> groups = {"redfish", "ssh"};

    UserCreateMap props;
    props[UserProperty::GroupNames] = std::move(groups);
    props[UserProperty::Privilege] = "priv-user";
    props[UserProperty::Enabled] = enabled;
    props[UserProperty::PasswordExpiration] = (uint64_t)1;

    EXPECT_THROW(
        UserMgr::createUser2(userName, props),
        sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);

    EXPECT_THROW(getUserInfo(userName),
                 sdbusplus::xyz::openbmc_project::User::Common::Error::
                     UserNameDoesNotExist);
}

TEST_F(UserMgrInTest, PasswordExpirationGetPassMaxDays)
{
    setGroupsMgr({"ssh"});
    const std::string userName = getNextUserName();

    EXPECT_CALL(*this, getShadowData(testing::StrEq(userName), _))
        .Times(2)
        .WillRepeatedly([](auto, struct spwd& spwd) {
            spwd.sp_lstchg = 10;
            spwd.sp_max = UserMgr::passMaxDaysFallback;
        });

    EXPECT_NO_THROW(UserMgr::createUser(userName, {"ssh"}, "priv-admin", true));

    EXPECT_EQ(getPasswordExpiration(userName),
              UserMgr::getDefaultPasswordExpiration());

    EXPECT_NO_THROW(UserMgr::deleteUser(userName));
}

TEST_F(UserMgrInTest, ReadLoginDefsPassMaxDaysReturnsValueFromFile)
{
    EXPECT_NO_THROW(dumpStringToFile("PASS_MAX_DAYS 180\n", tempLoginDefsFile));
    loginDefsFile = tempLoginDefsFile;
    EXPECT_EQ(readLoginDefsPassMaxDays(), 180);
}

TEST_F(UserMgrInTest, ReadLoginDefsPassMaxDaysReturnsFallbackIfFileMissing)
{
    EXPECT_NO_THROW(removeFile(tempLoginDefsFile));
    loginDefsFile = tempLoginDefsFile;
    EXPECT_EQ(readLoginDefsPassMaxDays(), UserMgr::passMaxDaysFallback);
}

TEST_F(UserMgrInTest, ReadLoginDefsPassMaxDaysReturnsFallbackIfKeyAbsent)
{
    EXPECT_NO_THROW(
        dumpStringToFile("# no PASS_MAX_DAYS here\n", tempLoginDefsFile));
    loginDefsFile = tempLoginDefsFile;
    EXPECT_EQ(readLoginDefsPassMaxDays(), UserMgr::passMaxDaysFallback);
}

TEST_F(UserMgrInTest, ReadLoginDefsPassMaxDaysIgnoresComments)
{
    EXPECT_NO_THROW(dumpStringToFile(
        "# PASS_MAX_DAYS 12345\nPASS_MAX_DAYS 365\n", tempLoginDefsFile));
    loginDefsFile = tempLoginDefsFile;
    EXPECT_EQ(readLoginDefsPassMaxDays(), 365);
}

// ensurePredefinedGroupsExist tests

// No predefined groups exist on the system -> executeGroupCreation called for
// each of the four predefined groups.
TEST_F(UserMgrInTest, EnsurePredefinedGroupsExist_AllGroupsMissing)
{
    EXPECT_CALL(*this, executeGroupCreation(testing::_))
        .Times(std::to_array({PREDEFINED_GROUPS}).size());

    EXPECT_NO_THROW(UserMgr::ensurePredefinedGroupsExist());
}

// executeGroupCreation throws InternalFailure -> error is swallowed, remaining
// groups are still processed.
TEST_F(UserMgrInTest, EnsurePredefinedGroupsExist_CreationFailureIsSuppressed)
{
    EXPECT_CALL(*this, executeGroupCreation(testing::_))
        .Times(std::to_array({PREDEFINED_GROUPS}).size())
        .WillRepeatedly(testing::Throw(InternalFailure()));

    EXPECT_NO_THROW(UserMgr::ensurePredefinedGroupsExist());
}

// Tests for UserMgr::userPasswordExpired(const std::string& userName, bool
// value) value=false rejects unexpiring, value=true calls chage --lastday 0,
// UID-0 user is always rejected by throwForUidZero.
TEST_F(UserMgrInTest, UserPasswordExpiredSetFalseThrowsNotAllowed)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    const std::string userName = getNextUserName();
    EXPECT_NO_THROW(
        UserMgr::createUser(userName, {"redfish", "ssh"}, "priv-user", true));

    EXPECT_THROW(UserMgr::userPasswordExpired(userName, false), NotAllowed);

    EXPECT_NO_THROW(UserMgr::deleteUser(userName));
}

TEST_F(UserMgrInTest, UserPasswordExpiredSetTrueUidZeroThrowsNotAllowed)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    const std::string userName = getNextUserName();
    EXPECT_NO_THROW(
        UserMgr::createUser(userName, {"redfish", "ssh"}, "priv-user", true));

    EXPECT_CALL(*this, getSystemUser(testing::StrEq(userName)))
        .WillOnce([]() {
            auto info = std::make_unique<struct SystemUserInfo>();
            info->pwd.pw_uid = 0;
            return info;
        })
        .WillOnce([]() {
            auto info = std::make_unique<struct SystemUserInfo>();
            info->pwd.pw_uid = 1000;
            return info;
        });

    EXPECT_THROW(UserMgr::userPasswordExpired(userName, true), NotAllowed);

    EXPECT_NO_THROW(UserMgr::deleteUser(userName));
}

TEST_F(UserMgrInTest, UserPasswordExpiredSetTrueSuccess)
{
    setGroupsMgr({"redfish", "ssh", "hostconsole", "ipmi"});
    const std::string userName = getNextUserName();
    EXPECT_NO_THROW(
        UserMgr::createUser(userName, {"redfish", "ssh"}, "priv-user", true));

    EXPECT_THROW(UserMgr::userPasswordExpired(userName, true), InternalFailure);

    EXPECT_NO_THROW(UserMgr::deleteUser(userName));
}

TEST_F(TestUserMgr, UserPasswordExpiredSetTrueNoOpIfAlreadyExpired)
{
    const std::string userName = getNextUserName();

    createLocalUser(userName, {"redfish", "ssh"}, "priv-user", true);

    auto& user = getUser(userName);

    user.UsersIface::userPasswordExpired(true);

    EXPECT_NO_THROW(user.userPasswordExpired(true));
}

TEST_F(UserMgrInTest, UpdateGroupsAndPrivIpmiGroupAddedForcesPasswordExpiry)
{
    std::vector<std::string> allGroups = {PREDEFINED_GROUPS};
    bool hasIpmi = std::ranges::find(allGroups, "ipmi") != allGroups.end();
    if (!hasIpmi)
    {
        GTEST_SKIP() << "IPMI group not configured";
    }

    const std::string username = getNextUserName();
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"redfish", "ssh"}, "priv-user", true));

    EXPECT_CALL(*this, userPasswordExpired(testing::StrEq(username), true))
        .Times(1);

    EXPECT_NO_THROW(
        updateGroupsAndPriv(username, {"ipmi", "ssh"}, "priv-user"));

    EXPECT_NO_THROW(UserMgr::deleteUser(username));
}

TEST_F(UserMgrInTest, UpdateGroupsAndPrivIpmiGroupRemovedForcesPasswordExpiry)
{
    std::vector<std::string> allGroups = {PREDEFINED_GROUPS};
    bool hasIpmi = std::ranges::find(allGroups, "ipmi") != allGroups.end();
    if (!hasIpmi)
    {
        GTEST_SKIP() << "IPMI group not configured";
    }

    const std::string username = getNextUserName();
    EXPECT_NO_THROW(
        UserMgr::createUser(username, {"ipmi", "ssh"}, "priv-user", true));

    EXPECT_CALL(*this, userPasswordExpired(testing::StrEq(username), true))
        .Times(1);

    EXPECT_NO_THROW(updateGroupsAndPriv(username, {"ssh"}, "priv-user"));

    EXPECT_NO_THROW(UserMgr::deleteUser(username));
}

} // namespace user
} // namespace phosphor

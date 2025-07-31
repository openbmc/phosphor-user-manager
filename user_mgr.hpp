/*
// Copyright (c) 2018 Intel Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
*/
#pragma once
#include "config.h"

#include "json_serializer.hpp"
#include "users.hpp"

#include <grp.h>
#include <pwd.h>
#include <shadow.h>
#include <sys/wait.h>
#include <unistd.h>

#include <phosphor-logging/elog-errors.hpp>
#include <phosphor-logging/elog.hpp>
#include <phosphor-logging/lg2.hpp>
#include <sdbusplus/bus.hpp>
#include <sdbusplus/server/object.hpp>
#include <xyz/openbmc_project/Common/error.hpp>
#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
#include <xyz/openbmc_project/HostInterface/CredentialBootstrapping/server.hpp>
#endif
#include <xyz/openbmc_project/User/AccountPolicy/server.hpp>
#include <xyz/openbmc_project/User/Manager/server.hpp>
#include <xyz/openbmc_project/User/MultiFactorAuthConfiguration/server.hpp>
#include <xyz/openbmc_project/User/TOTPState/server.hpp>

#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <variant>
#include <vector>

namespace phosphor
{
namespace user
{

/** @struct SystemUserInfo
 *  @brief Holds the result of a getpwnam_r() lookup.
 *         The buffer member owns the storage that the passwd fields point into.
 */
struct SystemUserInfo
{
    struct passwd pwd;
    std::vector<char> buffer;
};

/** @struct SystemGroupInfo
 *  @brief Holds the result of a getgrnam_r() lookup.
 *         The buffer member owns the storage that the group fields point into.
 */
struct SystemGroupInfo
{
    struct group grp;
    std::vector<char> buffer;
};

inline constexpr const char* userManagerConf = "/var/lib/phosphor-user-manager";

#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
inline constexpr const char* enableAfterResetProperty = "EnableAfterReset";
inline constexpr const char* credentialBootstrappingEnabledProperty =
    "CredentialBootstrappingEnabled";
inline constexpr const char* credentialBootstrappingRoleProperty =
    "CredentialBootstrappingRole";
#endif

inline constexpr size_t ipmiMaxUsers = 15;
inline constexpr size_t maxSystemUsers = MAX_SYSTEM_USERS;
inline constexpr uint8_t minPasswdLength = 8;
extern uint8_t maxPasswdLength; // MAX_PASSWORD_LENGTH;
inline constexpr size_t maxSystemGroupNameLength = 32;
inline constexpr size_t maxSystemGroupCount = 64;

using UserMgrIface = sdbusplus::xyz::openbmc_project::User::server::Manager;
using UserSSHLists =
    std::pair<std::vector<std::string>, std::vector<std::string>>;
using AccountPolicyIface =
    sdbusplus::xyz::openbmc_project::User::server::AccountPolicy;

using MultiFactorAuthConfigurationIface =
    sdbusplus::xyz::openbmc_project::User::server::MultiFactorAuthConfiguration;

using TOTPStateIface = sdbusplus::xyz::openbmc_project::User::server::TOTPState;
#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
using CredentialBootstrapping =
    base::HostInterface::server::CredentialBootstrapping;
#endif

using UserProperty =
    sdbusplus::common::xyz::openbmc_project::user::Manager::UserProperty;

#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
using Ifaces = sdbusplus::server::object_t<
    UserMgrIface, AccountPolicyIface, MultiFactorAuthConfigurationIface,
    TOTPStateIface, CredentialBootstrapping>;
#else
using Ifaces = sdbusplus::server::object_t<UserMgrIface, AccountPolicyIface,
                                           MultiFactorAuthConfigurationIface,
                                           TOTPStateIface>;
#endif

using Privilege = std::string;
using GroupList = std::vector<std::string>;
using UserEnabled = bool;
using PropertyName = std::string;
using ServiceEnabled = bool;
using PasswordExpiration = uint64_t;

using UserInfo =
    std::variant<Privilege, GroupList, UserEnabled, PasswordExpiration>;

using UserInfoMap = std::map<PropertyName, UserInfo>;

using UserCreateMap = std::map<UserProperty, UserInfo>;

using DbusUserObjPath = sdbusplus::object_path;

using DbusUserPropVariant = std::variant<Privilege, ServiceEnabled>;

using DbusUserObjProperties = std::map<PropertyName, DbusUserPropVariant>;

using Interface = std::string;

using DbusUserObjValue = std::map<Interface, DbusUserObjProperties>;

using DbusUserObj = std::map<DbusUserObjPath, DbusUserObjValue>;

using MultiFactorAuthType = sdbusplus::common::xyz::openbmc_project::user::
    MultiFactorAuthConfiguration::Type;
std::string getCSVFromVector(std::span<const std::string> vec);

bool removeStringFromCSV(std::string& csvStr, const std::string& delStr);

template <typename... ArgTypes>
std::vector<std::string> executeCmd(const char* path, ArgTypes&&... tArgs)
{
    int pipefd[2];

    if (pipe(pipefd) == -1)
    {
        lg2::error("Failed to create pipe: {ERROR}", "ERROR", strerror(errno));
        phosphor::logging::elog<
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure>();
        return {};
    }

    pid_t pid = fork();

    if (pid == -1)
    {
        lg2::error("Failed to fork process: {ERROR}", "ERROR", strerror(errno));
        phosphor::logging::elog<
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure>();
        close(pipefd[0]); // Close read end of pipe
        close(pipefd[1]); // Close write end of pipe
        return {};
    }

    if (pid == 0)         // Child process
    {
        close(pipefd[0]); // Close read end of pipe

        // Redirect write end of the pipe to stdout.
        if (dup2(pipefd[1], STDOUT_FILENO) == -1)
        {
            lg2::error("Failed to redirect stdout: {ERROR}", "ERROR",
                       strerror(errno));
            _exit(EXIT_FAILURE);
        }
        close(pipefd[1]); // Close write end of pipe

        std::vector<const char*> args = {path};
        (args.emplace_back(const_cast<const char*>(tArgs)), ...);
        args.emplace_back(nullptr);

        execv(path, const_cast<char* const*>(args.data()));

        // If exec returns, an error occurred
        lg2::error("Failed to execute command '{PATH}': {ERROR}", "PATH", path,
                   "ERROR", strerror(errno));
        _exit(EXIT_FAILURE);
    }

    // Parent process.

    close(pipefd[1]); // Close write end of pipe

    FILE* fp = fdopen(pipefd[0], "r");
    if (fp == nullptr)
    {
        lg2::error("Failed to open pipe for reading: {ERROR}", "ERROR",
                   strerror(errno));
        close(pipefd[0]);
        phosphor::logging::elog<
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure>();
        return {};
    }

    std::vector<std::string> results;
    char buffer[256];
    while (fgets(buffer, sizeof(buffer), fp) != nullptr)
    {
        std::string line = buffer;
        if (!line.empty() && line.back() == '\n')
        {
            line.pop_back(); // Remove newline character
        }
        results.emplace_back(line);
    }

    fclose(fp);
    close(pipefd[0]);

    int status;
    while (waitpid(pid, &status, 0) == -1)
    {
        // Need to retry on EINTR.
        if (errno == EINTR)
        {
            continue;
        }

        lg2::error("Failed to wait for child process: {ERROR}", "ERROR",
                   strerror(errno));
        phosphor::logging::elog<
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure>();
        return {};
    }

    if (WIFEXITED(status) && WEXITSTATUS(status) != 0)
    {
        lg2::error("Command {PATH} execution failed, return code {RETCODE}",
                   "PATH", path, "RETCODE", WEXITSTATUS(status));
        phosphor::logging::elog<
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure>();
    }

    return results;
}

/** @class UserMgr
 *  @brief Responsible for managing user accounts over the D-Bus interface.
 */
class UserMgr : public Ifaces
{
  public:
    UserMgr() = delete;
    ~UserMgr() = default;
    UserMgr(const UserMgr&) = delete;
    UserMgr& operator=(const UserMgr&) = delete;
    UserMgr(UserMgr&&) = delete;
    UserMgr& operator=(UserMgr&&) = delete;

    /** @brief Constructs UserMgr object.
     *
     *  @param[in] bus  - sdbusplus handler
     *  @param[in] path - D-Bus path
     */
    UserMgr(sdbusplus::bus_t& bus, const char* path);

    /** @brief create user method.
     *  This method creates a new user as requested
     *
     *  @param[in] userName - Name of the user which has to be created
     *  @param[in] groupNames - Group names list, to which user has to be added.
     *  @param[in] priv - Privilege of the user.
     *  @param[in] enabled - State of the user enabled / disabled.
     */
    void createUser(std::string userName, std::vector<std::string> groupNames,
                    std::string priv, bool enabled) override;

    /** @brief create user with password expiration method.
     *  This method creates a new user as requested
     *
     *  @param[in] userName - Name of the user which has to be created
     *  @param[in] props - Create user properties.
     */
    void createUser2(std::string userName, UserCreateMap props) override;

    /** @brief rename user method.
     *  This method renames the user as requested
     *
     *  @param[in] userName - current name of the user
     *  @param[in] newUserName - new user name to which it has to be renamed.
     */
    void renameUser(std::string userName, std::string newUserName) override;

    /** @brief delete user method.
     *  This method deletes the user as requested
     *
     *  @param[in] userName - Name of the user which has to be deleted
     */
    void deleteUser(std::string userName);

    /** @brief Update user groups & privilege.
     *  This method updates user groups & privilege
     *
     *  @param[in] userName - user name, for which update is requested
     *  @param[in] groupName - Group to be updated..
     *  @param[in] priv - Privilege to be updated.
     */
    void updateGroupsAndPriv(const std::string& userName,
                             std::vector<std::string> groups,
                             const std::string& priv);

    /** @brief Update user enabled state.
     *  This method enables / disables user
     *
     *  @param[in] userName - user name, for which update is requested
     *  @param[in] enabled - enable / disable the user
     */
    void userEnable(const std::string& userName, bool enabled);

    /** @brief get user enabled state
     *  method to get user enabled state.
     *
     *  @param[in] userName - name of the user
     *  @return - user enabled status (true/false)
     */
    virtual bool isUserEnabled(const std::string& userName);

    /** @brief update minimum password length requirement
     *
     *  @param[in] val - minimum password length
     *  @return - minimum password length
     */
    uint8_t minPasswordLength(uint8_t val) override;

    /** @brief update old password history count
     *
     *  @param[in] val - number of times old passwords has to be avoided
     *  @return - number of times old password has to be avoided
     */
    uint8_t rememberOldPasswordTimes(uint8_t val) override;

    /** @brief update maximum number of failed login attempt before locked
     *  out.
     *
     *  @param[in] val - number of allowed attempt
     *  @return - number of allowed attempt
     */
    uint16_t maxLoginAttemptBeforeLockout(uint16_t val) override;

    /** @brief update timeout to unlock the account
     *
     *  @param[in] val - value in seconds
     *  @return - value in seconds
     */
    uint32_t accountUnlockTimeout(uint32_t val) override;

    /** @brief parses the faillock output for locked user status
     *
     *  @param[in] - output from faillock for the user
     *  @return - true / false indicating user locked / un-locked
     **/
    bool parseFaillockForLockout(
        const std::vector<std::string>& faillockOutput);

    /** @brief lists user locked state for failed attempt
     *
     *  @param[in] - user name
     *  @return - true / false indicating user locked / un-locked
     **/
    virtual bool userLockedForFailedAttempt(const std::string& userName);

    /** @brief lists user locked state for failed attempt
     *
     *  @param[in] user name
     *  @param[in] value - false -unlock user account, true - no action taken
     **/
    bool userLockedForFailedAttempt(const std::string& userName,
                                    const bool& value);

    /** @brief shows if the user's password is expired
     *
     *  @param[in] user name
     *  @return - true / false indicating user password expired
     **/
    virtual bool userPasswordExpired(const std::string& userName);

    /** @brief expire user password
     *
     * @param[in]: user name
     * @param[in]: value - true only accepted, false throws NotAllowed
     **/
    virtual void userPasswordExpired(const std::string& userName, bool value);

    /** @brief returns user info
     *  Checks if user is local user, then returns map of properties of user.
     *  like user privilege, list of user groups, user enabled state and user
     *  locked state. If its not local user, then it checks if its a ldap user,
     *  then it gets the privilege mapping of the LDAP group.
     *
     *  @param[in] - user name
     *  @return -  map of user properties
     **/
    UserInfoMap getUserInfo(std::string userName) override;

    /** @brief get IPMI user count
     *  method to get IPMI user count
     *
     *  @return - returns user count
     */
    virtual size_t getIpmiUsersCount();

    void createGroup(std::string groupName) override;

    void deleteGroup(std::string groupName) override;
    MultiFactorAuthType enabled() const override
    {
        return MultiFactorAuthConfigurationIface::enabled();
    }
    MultiFactorAuthType enabled(MultiFactorAuthType value,
                                bool skipSignal) override;
    bool secretKeyRequired(std::string userName) override;
    static std::vector<std::string> readAllGroupsOnSystem();
    void load();
    JsonSerializer& getSerializer()
    {
        return serializer;
    }

    /** @brief user password expiration
     *  Password expiration is date time when the user password expires. The
     *  time is the Epoch time, number of seconds since 1 Jan 1970 00::00::00
     *  UTC. When zero value is returned, it means that password does not
     *  expire.
     *
     *  @param[in] user name
     *  @return - Epoch time when the user password expires
     **/
    uint64_t getPasswordExpiration(const std::string& userName) const;

    /** @brief update user password expiration
     *  Password expiration is date time when the user password expires. The
     *  time is the Epoch time, number of seconds since 1 Jan 1970 00::00::00
     *  UTC. When zero value is provided, it means that password does not
     *  expire.
     *
     *  @param[in] user name
     *  @param[in] Epoch time when the user password expires
     **/
    void setPasswordExpiration(const std::string& userName,
                               const uint64_t value);

#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
    bool enableAfterReset(bool value) override;
    bool credentialBootstrappingEnabled(bool value) override;
    CredentialBootstrapping::Role credentialBootstrappingRole(
        CredentialBootstrapping::Role value) override;
#endif

    /** @brief update BootStrapAccount backup state
     *
     * @param[in]: user name
     * @param[in]: bootStrapState bootStrap Account state
     *
     * @return - returns 0 on success otherwise return -1
     */
    int updateBootStrapState(const std::string& userName,
                             const bool& bootStrapState);

  protected:
    /** @brief get pam argument value
     *  method to get argument value from pam configuration
     *
     *  @param[in] confFile - path of the module config file from where arg has
     *  to be read
     *  @param[in] argName - argument name
     *  @param[out] argValue - argument value
     *  @param[in] createNew - create the configuration file or argument
     *                         when it does not already exist
     *
     *  @return 0 - success state of the function
     */
    int getPamModuleConfValue(const std::string& confFile,
                              const std::string& argName,
                              std::string& argValue);

    /** @brief set pam argument value
     *  method to set argument value in pam configuration
     *
     *  @param[in] confFile - path of the module config file in which argument
     *  value has to be set
     *  @param[in] argName - argument name
     *  @param[out] argValue - argument value
     *
     *  @return 0 - success state of the function
     */
    int setPamModuleConfValue(const std::string& confFile,
                              const std::string& argName,
                              const std::string& argValue,
                              bool createNew = false);

    /** @brief get the information of an existing user
     *  method to get information of an existing user as
     *  SystemUserInfo struct.
     *
     *  @param[in] userName - name of the user
     *
     *  @return - unique pointer of SystemUserInfo struct if user exists.
     *            returns nullptr if it doesn't exist.
     */
    virtual std::unique_ptr<struct SystemUserInfo> getSystemUser(
        const std::string& userName) const;

    /** @brief look up a system group by name, growing the getgrnam_r() buffer
     *         as needed for groups with many members.
     *
     *  sysconf(_SC_GETGR_R_SIZE_MAX) is only an initial hint; getgrnam_r() can
     *  still return ERANGE for large groups, so the buffer is grown and the
     *  lookup retried until it fits or a generous safety cap is reached.
     *
     *  @param[in]  groupName - name of the group
     *  @param[out] lookupStatus - if non-null, receives the final getgrnam_r()
     *              status. It is 0 when the group was found or is genuinely
     *              absent, and the failing errno otherwise (e.g. ERANGE).
     *
     *  @return - unique pointer of SystemGroupInfo struct if the group exists,
     *            nullptr if it does not exist or could not be looked up.
     */
    std::unique_ptr<struct SystemGroupInfo> getSystemGroup(
        const std::string& groupName, int* lookupStatus = nullptr) const;

    /** @brief remove argument from the configuration/storage file
     *
     *  @param[in] confFile - path of the module config file in which argument
     * value has to be set
     *  @param[in] argName - argument name
     *
     *  @return 0 - success state of the function
     */
    int removeConfKey(const std::string& confFile, const std::string& argName);

    /** @brief check for user presence
     *  method to check for user existence
     *
     *  @param[in] userName - name of the user
     *  @return -true if user exists and false if not.
     */
    bool isUserExist(const std::string& userName) const;

    /** @brief check for user presence at the system level
     *  method to check for user existence
     *
     *  @param[in] userName - name of the user
     *  @return -true if user exists and false if not.
     */
    virtual bool isUserExistSystem(const std::string& userName);

    size_t getNonIpmiUsersCount();

    /** @brief check user has UID 0
     *  method to check whether user is not UID 0 (i.e. root),
     *  and throw if it is.
     *
     *  @param[in] userName - name of the user
     */
    void throwForUidZero(const std::string& userName);

    /** @brief check user exists
     *  method to check whether user exist, and throw if not.
     *
     *  @param[in] userName - name of the user
     */
    void throwForUserDoesNotExist(const std::string& userName) const;

    /** @brief check user does not exist
     *  method to check whether does not exist, and throw if exists.
     *
     *  @param[in] userName - name of the user
     */
    void throwForUserExists(const std::string& userName);

    /** @brief check user name constraints
     *  method to check user name constraints and throw if failed.
     *
     *  @param[in] userName - name of the user
     *  @param[in] groupNames - user groups
     */
    void throwForUserNameConstraints(
        const std::string& userName,
        const std::vector<std::string>& groupNames);

    /** @brief check group user count
     *  method to check max group user count, and throw if limit reached
     *
     *  @param[in] groupNames - group name
     */
    void throwForMaxGrpUserCount(const std::vector<std::string>& groupNames);

    virtual void executeUserAdd(const char* userName, const char* groups,
                                bool sshRequested, bool enabled);

    virtual void executeUserDelete(const char* userName);

    /** @brief clear user's failure records
     *  method to clear user fail records and throw if failed.
     *
     *  @param[in] userName - name of the user
     */
    virtual void executeUserClearFailRecords(const char* userName);

    virtual void executeUserRename(const char* userName,
                                   const char* newUserName);

    virtual void executeUserModify(const char* userName, const char* newGroups,
                                   bool sshRequested);

    virtual void executeUserModifyUserEnable(const char* userName,
                                             bool enabled);

    virtual void executeGroupCreation(const char* groupName);

    virtual void executeGroupDeletion(const char* groupName);

    virtual void executeUserPasswordExpiration(
        const char* userName, const long int passwordLastChange,
        const long int passwordAge) const;

    virtual std::vector<std::string> getFailedAttempt(const char* userName);

    /** @brief check for valid privilege
     *  method to check valid privilege, and throw if invalid
     *
     *  @param[in] priv - privilege of the user
     */
    void throwForInvalidPrivilege(const std::string& priv);

    /** @brief check for valid groups
     *  method to check valid groups, and throw if invalid
     *
     *  @param[in] groupNames - user groups
     */
    void throwForInvalidGroups(const std::vector<std::string>& groupName);

    void initializeAccountPolicy();

#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
    void initializeCredentialBootstraping();
#endif

    /** @brief ensure all predefined groups exist on the system
     *  Iterates over |predefinedGroups| and creates any that are missing
     *  from /etc/group. This recovers the case where a firmware update adds
     *  a new predefined group to the read-only rootfs but the persistent
     *  /etc/group overlay still shadows the old file (so the group only
     *  appeared after a factory reset previously).
     */
    void ensurePredefinedGroupsExist();

    /** @brief checks if the group creation meets all constraints
     *
     *  @param[in] groupName - group to check
     */
    void checkCreateGroupConstraints(const std::string& groupName);

    /** @brief checks if the group deletion meets all constraints
     *
     *  @param[in] groupName - group to check
     */
    void checkDeleteGroupConstraints(const std::string& groupName);

    /** @brief checks if the group name is legal and whether it's allowed to
     *  change. The daemon doesn't allow arbitrary group to be created
     *
     *  @param[in] groupName - group to check
     */
    void checkAndThrowForDisallowedGroupCreation(const std::string& groupName);

  protected:
    /** @brief groups manager container */
    std::vector<std::string> groupsMgr;

  private:
    /** @brief sdbusplus handler */
    sdbusplus::bus_t& bus;

    /** @brief object path */
    const std::string path;

    /** @brief serializer for mfa */
    JsonSerializer serializer;
    /** @brief privilege manager container */
    const std::vector<std::string> privMgr = {"priv-admin", "priv-operator",
                                              "priv-user"};

    /** @brief map container to hold users object */

    std::unordered_map<std::string, std::unique_ptr<phosphor::user::Users>>
        usersList;

    /** @brief get users in group
     *  method to get group user list
     *
     *  @param[in] groupName - group name
     *
     *  @return userList  - list of users in the group.
     */
    std::vector<std::string> getUsersInGroup(const std::string& groupName);

    /** @brief get user & SSH users list
     *  method to get the users and ssh users list.
     *
     *  @return - vector of User & SSH user lists
     */
    UserSSHLists getUserAndSshGrpList();

    /** @brief initialize the user manager objects
     *  method to initialize the user manager objects accordingly
     *
     */
    void initUserObjects();

    /** @brief get service name
     *  method to get dbus service name
     *
     *  @param[in] path - object path
     *  @param[in] intf - interface
     *  @return - service name
     */
    std::string getServiceName(std::string&& path, std::string&& intf);

    /** @brief get primary group ID of specified user
     *
     *  @param[in] - userName
     *  @return - primary group ID
     */
    virtual gid_t getPrimaryGroup(const std::string& userName) const;

    /** @brief check whether if the user is a member of the group
     *
     *  @param[in] - userName
     *  @param[in] - ID of the user's primary group
     *  @param[in] - groupName
     *  @return - true if the user is a member of the group
     */
    virtual bool isGroupMember(const std::string& userName, gid_t primaryGid,
                               const std::string& groupName) const;

  protected:
    /** @brief get privilege mapper object
     *  method to get dbus privilege mapper object
     *
     *  @return - map of user object
     */
    virtual DbusUserObj getPrivilegeMapperObject();

    /** @brief the handle of the property change signal of the properties
     *         in xyz.openbmc_project.HostInterface.CredentialBootstrapping
     *         interface.
     *
     * @param[in] - sdbusplus property changed message
     *
     */
    void onCredentialPropChanged(sdbusplus::message_t& message);

#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
    /** @brief remove all bootStrap account when the CurrentHostState transition
     *  to not running
     *
     */
    void removeAllBootStrapAccount(void);
#endif

    /** @brief the handle of the property change signal of CurrentHostState
     *  property in xyz.openbmc_project.State.Host interface.
     */
    void onPowerChanged(sdbusplus::message_t& message);

    friend class TestUserMgr;

    std::string faillockConfigFile;
    std::string pwHistoryConfigFile;
    std::string pwQualityConfigFile;
    std::string loginDefsFile;

    std::string bootStrapStateFile;

    sdbusplus::bus::match_t hostTransitionMatch;

  private:
    void createUserImpl(const std::string& userName, UserCreateMap props);

    void setPasswordExpirationImpl(const std::string& userName,
                                   const uint64_t value);

    void deleteUserImpl(const std::string& userName);

  public:
    // These functions & constants need to be public for tests

    static constexpr long int passMaxDaysFallback = 99999;

    /** @brief value of a password maximum age indicating that the password does
     *  not expire
     *
     **/
    static constexpr long int getUnexpiringPasswordAge()
    {
        return -1;
    }

    /** @brief date time value indicating that a password does not expire
     *
     **/
    static constexpr uint64_t getUnexpiringPasswordTime()
    {
        return 0;
    }

    /** @brief date time value indicating that a password expiration is not set
     *
     **/
    static constexpr uint64_t getDefaultPasswordExpiration()
    {
        // default password expiration value
        return std::numeric_limits<uint64_t>::max();
    }

    /** @brief read PASS_MAX_DAYS from /etc/login.defs
     *  Parses loginDefsFile for the PASS_MAX_DAYS key. Returns the value
     *  found, or passMaxDaysFallback if the file is missing or the key is
     *  absent.
     **/
    long int readLoginDefsPassMaxDays() const;

  protected:
    // This function needs to be virtual and protected for tests
    virtual void getShadowData(const std::string& userName,
                               struct spwd& spwd) const;

    /* Cached value of PASS_MAX_DAYS read from loginDefsFile at startup.
    // Not refreshed if the file changes at runtime; this is consistent
    // with how the other PAM policy values are handled (initializeAccountPolicy
    // reads them once at construction and caches them) */
    long int loginDefsPassMaxDays;
};

} // namespace user
} // namespace phosphor

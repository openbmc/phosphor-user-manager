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

#include "config.h"

#include "user_mgr.hpp"

#include "file.hpp"
#include "shadowlock.hpp"
#include "users.hpp"

#include <grp.h>
#include <pwd.h>
#include <shadow.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <boost/container/flat_map.hpp>
#include <phosphor-logging/elog-errors.hpp>
#include <phosphor-logging/elog.hpp>
#include <phosphor-logging/lg2.hpp>
#include <sdbusplus/bus/match.hpp>
#include <xyz/openbmc_project/Common/error.hpp>
#include <xyz/openbmc_project/User/Common/error.hpp>
#include <xyz/openbmc_project/User/Manager/common.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <numeric>
#include <regex>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
#include <unordered_map>
#endif
#include <vector>
namespace phosphor
{
namespace user
{

namespace rules = sdbusplus::bus::match::rules;

static constexpr const char* passwdFileName = "/etc/passwd";
static constexpr size_t ipmiMaxUserNameLen = 16;
static constexpr size_t systemMaxUserNameLen = 100;
static constexpr const char* grpSsh = "ssh";
static constexpr long secondsPerDay = 60 * 60 * 24;

uint8_t maxPasswdLength = MAX_PASSWORD_LENGTH;
// pam modules related
static constexpr const char* minPasswdLenProp = "minlen";
static constexpr const char* remOldPasswdCount = "remember";
static constexpr const char* maxFailedAttempt = "deny";
static constexpr const char* unlockTimeout = "unlock_time";
static constexpr const char* defaultFaillockConfigFile =
    "/etc/security/faillock.conf";
static constexpr const char* defaultPWHistoryConfigFile =
    "/etc/security/pwhistory.conf";
static constexpr const char* defaultPWQualityConfigFile =
    "/etc/security/pwquality.conf";
static constexpr const char* defaultLoginDefsFile = "/etc/login.defs";

// Object Manager related
static constexpr const char* ldapMgrObjBasePath =
    "/xyz/openbmc_project/user/ldap";

// Object Mapper related
static constexpr const char* objMapperService =
    "xyz.openbmc_project.ObjectMapper";
static constexpr const char* objMapperPath =
    "/xyz/openbmc_project/object_mapper";
static constexpr const char* objMapperInterface =
    "xyz.openbmc_project.ObjectMapper";

// Power state D-Bus related
static constexpr const char* hostStatePath = "/xyz/openbmc_project/state/host0";
static constexpr const char* hostStateInterface =
    "xyz.openbmc_project.State.Host";
static constexpr const char* currentHostStateProp = "CurrentHostState";

using namespace phosphor::logging;
using InsufficientPermission =
    sdbusplus::xyz::openbmc_project::Common::Error::InsufficientPermission;
using InternalFailure =
    sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure;
using InvalidArgument =
    sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument;
using UserNameExists =
    sdbusplus::xyz::openbmc_project::User::Common::Error::UserNameExists;
using UserNameDoesNotExist =
    sdbusplus::xyz::openbmc_project::User::Common::Error::UserNameDoesNotExist;
using UserNameGroupFail =
    sdbusplus::xyz::openbmc_project::User::Common::Error::UserNameGroupFail;
using NoResource =
    sdbusplus::xyz::openbmc_project::User::Common::Error::NoResource;
using NotAllowed = sdbusplus::xyz::openbmc_project::Common::Error::NotAllowed;
using NotAllowedArgument = xyz::openbmc_project::Common::NotAllowed;
using Argument = xyz::openbmc_project::Common::InvalidArgument;
using GroupNameExists =
    sdbusplus::xyz::openbmc_project::User::Common::Error::GroupNameExists;
using GroupNameDoesNotExists =
    sdbusplus::xyz::openbmc_project::User::Common::Error::GroupNameDoesNotExist;
using UserProperty =
    sdbusplus::common::xyz::openbmc_project::user::Manager::UserProperty;

namespace
{
constexpr auto mfaConfPath = "/var/lib/usr_mgr.conf";
// The hardcoded groups in OpenBMC projects
constexpr auto predefinedGroups = std::to_array({PREDEFINED_GROUPS});

// These prefixes are for Dynamic Redfish authorization. See
// https://github.com/openbmc/docs/blob/master/designs/redfish-authorization.md

// Base role and base privileges are added by Redfish implementation (e.g.,
// BMCWeb) at compile time
constexpr std::array<const char*, 4> allowedGroupPrefix = {
    "openbmc_rfr_",  // OpenBMC Redfish Base Role
    "openbmc_rfp_",  // OpenBMC Redfish Base Privileges
    "openbmc_orfr_", // OpenBMC Redfish OEM Role
    "openbmc_orfp_", // OpenBMC Redfish OEM Privileges
};

#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
const std::unordered_map<std::string, CredentialBootstrapping::Role>
    roleIdFromPrivilege = {
        {"priv-admin", CredentialBootstrapping::Role::Administrator},
        {"priv-operator", CredentialBootstrapping::Role::Operator},
        {"priv-user", CredentialBootstrapping::Role::ReadOnly},
};

const std::unordered_map<CredentialBootstrapping::Role, std::string>
    privilegeFromRoleId = {
        {CredentialBootstrapping::Role::Administrator, "priv-admin"},
        {CredentialBootstrapping::Role::Operator, "priv-operator"},
        {CredentialBootstrapping::Role::ReadOnly, "priv-user"},
};
#endif

// Valid user name regexes for regular and users in the ipmi group
static constexpr const char* validUserNameRegex = "^[a-zA-Z_][a-zA-Z_0-9.]*$";
static constexpr const char* validUserNameIpmiRegex =
    "^[a-zA-Z_][a-zA-Z_0-9]*$";

template <typename T>
T parseUnsignedConfigValue(std::string_view valueStr)
{
    static_assert(std::is_unsigned_v<T>, "T must be an unsigned integer");

    if (valueStr.empty())
    {
        throw std::invalid_argument("empty value");
    }

    if (!std::all_of(valueStr.begin(), valueStr.end(), [](char c) {
            return std::isdigit(static_cast<unsigned char>(c)) != 0;
        }))
    {
        throw std::invalid_argument("value contains non-digit characters");
    }

    unsigned long long parsedValue =
        std::stoull(std::string(valueStr), nullptr, 10);
    if (parsedValue >
        static_cast<unsigned long long>(std::numeric_limits<T>::max()))
    {
        throw std::out_of_range("value exceeds allowed range");
    }

    return static_cast<T>(parsedValue);
}

void checkAndThrowsForGroupChangeAllowed(const std::string& groupName)
{
    bool allowed = false;
    for (std::string_view prefix : allowedGroupPrefix)
    {
        if (groupName.starts_with(prefix))
        {
            allowed = true;
            break;
        }
    }
    if (!allowed)
    {
        lg2::error("Group name '{GROUP}' is not in the allowed list", "GROUP",
                   groupName);
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("Group Name"),
                              Argument::ARGUMENT_VALUE(groupName.c_str()));
    }
}

long currentDate()
{
    const auto date = std::chrono::duration_cast<std::chrono::days>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();

    if (date > std::numeric_limits<long>::max())
    {
        return std::numeric_limits<long>::max();
    }

    if (date < std::numeric_limits<long>::min())
    {
        return std::numeric_limits<long>::min();
    }

    return date;
}

uint64_t daysToSeconds(const uint64_t days)
{
    const uint64_t dateSeconds =
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::days{days})
            .count();

    return dateSeconds;
}

uint64_t secondsToDays(const uint64_t seconds)
{
    const uint64_t dateDays = seconds / secondsPerDay;

    return dateDays;
}

std::optional<std::pair<size_t, size_t>> findPamArgValueRange(
    std::string_view line, std::string_view argName)
{
    if (argName.empty())
    {
        return std::nullopt;
    }

    size_t searchPos = 0;
    while ((searchPos = line.find(argName, searchPos)) != std::string::npos)
    {
        const bool tokenBoundary =
            (searchPos == 0) ||
            std::isspace(static_cast<unsigned char>(line[searchPos - 1]));
        const size_t equalPos = searchPos + argName.size();
        if (!tokenBoundary || equalPos >= line.size() || line[equalPos] != '=')
        {
            ++searchPos;
            continue;
        }

        size_t valueStart = equalPos + 1;
        size_t valueEnd = valueStart;
        while (valueEnd < line.size() &&
               !std::isspace(static_cast<unsigned char>(line[valueEnd])))
        {
            ++valueEnd;
        }

        return std::make_pair(valueStart, valueEnd);
    }

    return std::nullopt;
}

} // namespace

std::string getCSVFromVector(std::span<const std::string> vec)
{
    if (vec.empty())
    {
        return "";
    }
    return std::accumulate(std::next(vec.begin()), vec.end(), vec[0],
                           [](std::string&& val, std::string_view element) {
                               val += ',';
                               val += element;
                               return val;
                           });
}

bool removeStringFromCSV(std::string& csvStr, const std::string& delStr)
{
    std::string::size_type delStrPos = csvStr.find(delStr);
    if (delStrPos != std::string::npos)
    {
        // need to also delete the comma char
        if (delStrPos == 0)
        {
            csvStr.erase(delStrPos, delStr.size() + 1);
        }
        else
        {
            csvStr.erase(delStrPos - 1, delStr.size() + 1);
        }
        return true;
    }
    return false;
}

std::unique_ptr<struct SystemUserInfo> UserMgr::getSystemUser(
    const std::string& userName) const
{
    static auto buflen = sysconf(_SC_GETPW_R_SIZE_MAX);
    if (buflen <= 0)
    {
        // Use a default size if there is no hard limit suggested by sysconf()
        buflen = 1024;
    }

    auto res = std::make_unique<struct SystemUserInfo>();
    res->buffer = std::vector<char>(buflen);

    struct passwd* pwdPtr = nullptr;

    auto status = getpwnam_r(userName.c_str(), &res->pwd, res->buffer.data(),
                             res->buffer.size(), &pwdPtr);
    // On success, getpwnam_r() returns zero, and set *pwdPtr to pwd.
    // If no matching password record was found, these functions return 0
    // and store NULL in *pwdPtr
    if (!status && (&res->pwd == pwdPtr))
    {
        return res;
    }

    return nullptr;
}

std::unique_ptr<struct SystemGroupInfo> UserMgr::getSystemGroup(
    const std::string& groupName, int* lookupStatus) const
{
    auto buflen = sysconf(_SC_GETGR_R_SIZE_MAX);
    if (buflen <= 0)
    {
        // sysconf() only offers an initial hint; use a sane default when it is
        // unknown. getgrnam_r() may still need more room (handled below).
        buflen = 1024;
    }

    auto res = std::make_unique<struct SystemGroupInfo>();
    res->buffer.resize(buflen);
    struct group* grpPtr = nullptr;

    // Groups with many members can need far more space than the sysconf() hint,
    // in which case getgrnam_r() returns ERANGE. Grow the buffer and retry
    // until the entry fits or a generous safety cap is reached, so a large
    // group can never be misreported as missing.
    constexpr size_t maxGroupBufferLength = 1024 * 1024;
    int status = getgrnam_r(groupName.c_str(), &res->grp, res->buffer.data(),
                            res->buffer.size(), &grpPtr);
    while (status == ERANGE && res->buffer.size() < maxGroupBufferLength)
    {
        res->buffer.resize(res->buffer.size() * 2);
        lg2::debug(
            "Increased getgrnam_r() buffer for group '{GROUP}' to {SIZE}",
            "GROUP", groupName, "SIZE", res->buffer.size());
        status = getgrnam_r(groupName.c_str(), &res->grp, res->buffer.data(),
                            res->buffer.size(), &grpPtr);
    }

    if (lookupStatus != nullptr)
    {
        *lookupStatus = status;
    }

    // On success getgrnam_r() returns 0 and sets grpPtr to &res->grp. A 0
    // return with a null grpPtr means the group genuinely does not exist.
    if (status == 0 && grpPtr == &res->grp)
    {
        return res;
    }

    if (status == ERANGE)
    {
        lg2::error(
            "Group '{GROUP}' info exceeds {SIZE} bytes; cannot look it up",
            "GROUP", groupName, "SIZE", maxGroupBufferLength);
    }
    else if (status != 0)
    {
        lg2::error("Failed to look up group '{GROUP}': {STATUS}", "GROUP",
                   groupName, "STATUS", status);
    }
    // status == 0 with a null grpPtr -> group not found; the caller decides
    // whether that is an error worth logging.
    return nullptr;
}

bool UserMgr::isUserExist(const std::string& userName) const
{
    if (userName.empty())
    {
        lg2::error("User name is empty");
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("User name"),
                              Argument::ARGUMENT_VALUE("Null"));
    }
    return usersList.contains(userName);
}

bool UserMgr::isUserExistSystem(const std::string& userName)
{
    if (userName.empty())
    {
        lg2::error("User name is empty");
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("User name"),
                              Argument::ARGUMENT_VALUE("Null"));
    }

    return getSystemUser(userName) != nullptr;
}

void UserMgr::throwForUserDoesNotExist(const std::string& userName) const
{
    if (!isUserExist(userName))
    {
        lg2::error("User '{USERNAME}' does not exist", "USERNAME", userName);
        elog<UserNameDoesNotExist>();
    }
}

void UserMgr::checkAndThrowForDisallowedGroupCreation(
    const std::string& groupName)
{
    if (groupName.size() > maxSystemGroupNameLength ||
        !std::regex_match(groupName.c_str(),
                          std::regex("[a-zA-Z_][a-zA-Z_0-9]*")))
    {
        lg2::error("Invalid group name '{GROUP}'", "GROUP", groupName);
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("Group Name"),
                              Argument::ARGUMENT_VALUE(groupName.c_str()));
    }
    checkAndThrowsForGroupChangeAllowed(groupName);
}

void UserMgr::throwForUserExists(const std::string& userName)
{
    if (isUserExist(userName) || isUserExistSystem(userName))
    {
        lg2::error("User '{USERNAME}' already exists", "USERNAME", userName);
        elog<UserNameExists>();
    }
}

void UserMgr::throwForUserNameConstraints(
    const std::string& userName, const std::vector<std::string>& groupNames)
{
    bool isIpmiUser = std::ranges::contains(groupNames, "ipmi");
    if (isIpmiUser)
    {
        if (userName.length() > ipmiMaxUserNameLen)
        {
            lg2::error("User '{USERNAME}' exceeds IPMI username length limit "
                       "({LENGTH} > {LIMIT})",
                       "USERNAME", userName, "LENGTH", userName.length(),
                       "LIMIT", ipmiMaxUserNameLen);
            elog<UserNameGroupFail>(
                xyz::openbmc_project::User::Common::UserNameGroupFail::REASON(
                    "IPMI length"));
        }
    }
    if (userName.length() > systemMaxUserNameLen)
    {
        lg2::error("User '{USERNAME}' exceeds system username length limit "
                   "({LENGTH} > {LIMIT})",
                   "USERNAME", userName, "LENGTH", userName.length(), "LIMIT",
                   systemMaxUserNameLen);
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("User name"),
                              Argument::ARGUMENT_VALUE("Invalid length"));
    }
    if ((!isIpmiUser &&
         !std::regex_match(userName, std::regex(validUserNameRegex))) ||
        (isIpmiUser &&
         !std::regex_match(userName, std::regex(validUserNameIpmiRegex))))
    {
        lg2::error("Invalid username '{USERNAME}'", "USERNAME", userName);
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("User name"),
                              Argument::ARGUMENT_VALUE("Invalid data"));
    }
}

void UserMgr::throwForUidZero(const std::string& userName)
{
    auto systemUser = getSystemUser(userName);
    if (systemUser && systemUser->pwd.pw_uid == 0)
    {
        lg2::error("User '{USERNAME}' is UID 0", "USERNAME", userName);
        elog<NotAllowed>(NotAllowedArgument::REASON("User is UID 0"));
    }
}

void UserMgr::throwForMaxGrpUserCount(
    const std::vector<std::string>& groupNames)
{
    if (std::find(groupNames.begin(), groupNames.end(), "ipmi") !=
        groupNames.end())
    {
        if (getIpmiUsersCount() >= ipmiMaxUsers)
        {
            lg2::error("IPMI user limit reached");
            elog<NoResource>(
                xyz::openbmc_project::User::Common::NoResource::REASON(
                    "IPMI user limit reached"));
        }
    }
    else
    {
        if (usersList.size() > 0 && (usersList.size() - getIpmiUsersCount()) >=
                                        (maxSystemUsers - ipmiMaxUsers))
        {
            lg2::error("Non-ipmi User limit reached");
            elog<NoResource>(
                xyz::openbmc_project::User::Common::NoResource::REASON(
                    "Non-ipmi user limit reached"));
        }
    }
}

void UserMgr::throwForInvalidPrivilege(const std::string& priv)
{
    if ((std::find(privMgr.begin(), privMgr.end(), priv) == privMgr.end()))
    {
        lg2::error("Invalid privilege '{PRIVILEGE}'", "PRIVILEGE", priv);
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("Privilege"),
                              Argument::ARGUMENT_VALUE(priv.c_str()));
    }
}

void UserMgr::throwForInvalidGroups(const std::vector<std::string>& groupNames)
{
    for (auto& group : groupNames)
    {
        if (std::find(groupsMgr.begin(), groupsMgr.end(), group) ==
            groupsMgr.end())
        {
            lg2::error("Invalid Group Name '{GROUPNAME}'", "GROUPNAME", group);
            elog<InvalidArgument>(Argument::ARGUMENT_NAME("GroupName"),
                                  Argument::ARGUMENT_VALUE(group.c_str()));
        }
    }
}

std::vector<std::string> UserMgr::readAllGroupsOnSystem()
{
    std::vector<std::string> allGroups = {predefinedGroups.begin(),
                                          predefinedGroups.end()};
    // rewinds to the beginning of the group database
    setgrent();
    struct group* gr = getgrent();
    while (gr != nullptr)
    {
        std::string group(gr->gr_name);
        for (std::string_view prefix : allowedGroupPrefix)
        {
            if (group.starts_with(prefix))
            {
                allGroups.push_back(gr->gr_name);
            }
        }
        gr = getgrent();
    }
    // close the group database
    endgrent();
    return allGroups;
}

void UserMgr::createUserImpl(const std::string& userName, UserCreateMap props)
{
    auto priv = std::get<std::string>(props[UserProperty::Privilege]);
    auto isEnabled = std::get<bool>(props[UserProperty::Enabled]);
    auto groupNames =
        std::get<std::vector<std::string>>(props[UserProperty::GroupNames]);

    auto passwordExpiration = getDefaultPasswordExpiration();
    if (props.contains(UserProperty::PasswordExpiration))
        passwordExpiration =
            std::get<uint64_t>(props[UserProperty::PasswordExpiration]);

    throwForInvalidPrivilege(priv);
    throwForInvalidGroups(groupNames);
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    throwForUserExists(userName);
    throwForUserNameConstraints(userName, groupNames);
    throwForMaxGrpUserCount(groupNames);

    std::string groups = getCSVFromVector(groupNames);
    bool sshRequested = removeStringFromCSV(groups, grpSsh);

    // treat privilege as a group - This is to avoid using different file to
    // store the same.
    if (!priv.empty())
    {
        if (groups.size() != 0)
        {
            groups += ",";
        }
        groups += priv;
    }
    try
    {
        executeUserAdd(userName.c_str(), groups.c_str(), sshRequested,
                       isEnabled);
    }
    catch (const InternalFailure& e)
    {
        if (isUserExistSystem(userName))
        {
            lg2::warning(
                "User created despite error, attempting to delete user",
                "USERNAME", userName);
            executeUserDelete(userName.c_str());
        }
        else
        {
            lg2::error("Unable to create new user '{USERNAME}'", "USERNAME",
                       userName);
        }
        elog<InternalFailure>();
    }

    // Add the users object before sending out the signal
    sdbusplus::object_path tempObjPath(usersObjPath);
    tempObjPath /= userName;
    std::string userObj(tempObjPath);
    std::sort(groupNames.begin(), groupNames.end());
    usersList.emplace(userName, std::make_unique<phosphor::user::Users>(
                                    bus, userObj.c_str(), groupNames, priv,
                                    isEnabled, passwordExpiration, *this));
    serializer.store();
    lg2::info("User '{USERNAME}' created successfully", "USERNAME", userName);
}

void UserMgr::createUser(std::string userName,
                         std::vector<std::string> groupNames, std::string priv,
                         bool enabled)
{
    UserCreateMap props;
    props[UserProperty::GroupNames] = std::move(groupNames);
    props[UserProperty::Privilege] = std::move(priv);
    props[UserProperty::Enabled] = enabled;

    createUserImpl(userName, props);
    lg2::info("User '{USERNAME}' created successfully", "USERNAME", userName);
}

void UserMgr::deleteUserImpl(const std::string& userName)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};

    // Clear fail records first, but don't let failure block the actual
    // deletion. If it fails, the user account is still removed.
    try
    {
        executeUserClearFailRecords(userName.c_str());
    }
    catch (const InternalFailure& e)
    {
        lg2::warning(
            "Failed to clear fail records for '{USERNAME}', continuing with deletion",
            "USERNAME", userName);
    }
    try
    {
        executeUserDelete(userName.c_str());
    }
    catch (const InternalFailure& e)
    {
        if (!isUserExistSystem(userName))
        {
            lg2::warning(
                "Delete User '{USERNAME}' failed, and user is no longer present, treating as success",
                "USERNAME", userName);
        }
        else
        {
            lg2::error("Delete User '{USERNAME}' failed", "USERNAME", userName);
            elog<InternalFailure>();
        }
    }

    removeConfKey(bootStrapStateFile, userName);
    usersList.erase(userName);
    serializer.store();
    lg2::info("User '{USERNAME}' deleted successfully", "USERNAME", userName);
}

void UserMgr::deleteUser(std::string userName)
{
    throwForUserDoesNotExist(userName);
    throwForUidZero(userName);
    deleteUserImpl(userName);
    lg2::info("User '{USERNAME}' deleted successfully", "USERNAME", userName);
}

void UserMgr::checkDeleteGroupConstraints(const std::string& groupName)
{
    if (std::find(groupsMgr.begin(), groupsMgr.end(), groupName) ==
        groupsMgr.end())
    {
        lg2::error("Group '{GROUP}' does not exist", "GROUP", groupName);
        elog<GroupNameDoesNotExists>();
    }
    checkAndThrowsForGroupChangeAllowed(groupName);
}

void UserMgr::deleteGroup(std::string groupName)
{
    checkDeleteGroupConstraints(groupName);
    try
    {
        executeGroupDeletion(groupName.c_str());
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Failed to delete group '{GROUP}'", "GROUP", groupName);
        elog<InternalFailure>();
    }

    groupsMgr.erase(std::find(groupsMgr.begin(), groupsMgr.end(), groupName));
    UserMgrIface::allGroups(groupsMgr);
    lg2::info("Successfully deleted group '{GROUP}'", "GROUP", groupName);
}

void UserMgr::checkCreateGroupConstraints(const std::string& groupName)
{
    if (std::find(groupsMgr.begin(), groupsMgr.end(), groupName) !=
        groupsMgr.end())
    {
        lg2::error("Group '{GROUP}' already exists", "GROUP", groupName);
        elog<GroupNameExists>();
    }
    checkAndThrowForDisallowedGroupCreation(groupName);
    if (groupsMgr.size() >= maxSystemGroupCount)
    {
        lg2::error("Group limit reached");
        elog<NoResource>(xyz::openbmc_project::User::Common::NoResource::REASON(
            "Group limit reached"));
    }
}

void UserMgr::createGroup(std::string groupName)
{
    checkCreateGroupConstraints(groupName);
    try
    {
        executeGroupCreation(groupName.c_str());
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Failed to create group '{GROUP}'", "GROUP", groupName);
        elog<InternalFailure>();
    }
    groupsMgr.push_back(groupName);
    UserMgrIface::allGroups(groupsMgr);
}

void UserMgr::renameUser(std::string userName, std::string newUserName)
{
    bool err = false;
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    throwForUserDoesNotExist(userName);
    throwForUserExists(newUserName);
    throwForUserNameConstraints(newUserName, usersList[userName]->userGroups());
    try
    {
        executeUserRename(userName.c_str(), newUserName.c_str());
    }
    catch (const InternalFailure& e)
    {
        if (isUserExistSystem(newUserName))
        {
            lg2::error(
                "Rename '{USERNAME}' to '{NEWUSERNAME}' partially failed",
                "USERNAME", userName, "NEWUSERNAME", newUserName);
            err = true;
        }
        else
        {
            lg2::error("Rename '{USERNAME}' to '{NEWUSERNAME}' failed",
                       "USERNAME", userName, "NEWUSERNAME", newUserName);
            elog<InternalFailure>();
        }
    }
    const auto& user = usersList[userName];
    std::string priv = user.get()->userPrivilege();
    std::vector<std::string> groupNames = user.get()->userGroups();
    bool isEnabled = user.get()->userEnabled();
    uint64_t passwordExpiration = user.get()->passwordExpiration();
#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
    bool bootStrapAccount = user.get()->bootStrapAccount();
#endif
    sdbusplus::object_path tempObjPath(usersObjPath);
    tempObjPath /= newUserName;
    std::string newUserObj(tempObjPath);
    // Special group 'ipmi' needs a way to identify user renamed, in order to
    // update encrypted password. It can't rely only on InterfacesRemoved &
    // InterfacesAdded. So first send out userRenamed signal.
    this->userRenamed(userName, newUserName);
    usersList.erase(userName);
    usersList.emplace(newUserName,
                      std::make_unique<phosphor::user::Users>(
                          bus, newUserObj.c_str(), groupNames, priv, isEnabled,
                          passwordExpiration, *this));

#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
    // A bootstrap account stays a bootstrap account after a rename. Its
    // entry in the state file is keyed by user name, so move it as well.
    if (bootStrapAccount)
    {
        removeConfKey(bootStrapStateFile, userName);
        if (!usersList[newUserName]->bootStrapAccount(true))
        {
            lg2::error(
                "Failed to keep BootStrapAccount for renamed user {USERNAME}",
                "USERNAME", newUserName);
        }
    }
#endif

    if (err)
    {
        elog<InternalFailure>();
    }
}

void UserMgr::updateGroupsAndPriv(const std::string& userName,
                                  std::vector<std::string> groupNames,
                                  const std::string& priv)
{
    throwForInvalidPrivilege(priv);
    throwForInvalidGroups(groupNames);
    throwForUidZero(userName);
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    throwForUserDoesNotExist(userName);
    const std::vector<std::string>& oldGroupNames =
        usersList[userName]->userGroups();
    std::vector<std::string> groupDiff;
    // Note: already dealing with sorted group lists.
    std::set_symmetric_difference(oldGroupNames.begin(), oldGroupNames.end(),
                                  groupNames.begin(), groupNames.end(),
                                  std::back_inserter(groupDiff));
    if (std::find(groupDiff.begin(), groupDiff.end(), "ipmi") !=
        groupDiff.end())
    {
        throwForUserNameConstraints(userName, groupNames);
        throwForMaxGrpUserCount(groupNames);
        userPasswordExpired(userName, true);
    }

    std::string groups = getCSVFromVector(groupNames);
    bool sshRequested = removeStringFromCSV(groups, grpSsh);

    // treat privilege as a group - This is to avoid using different file to
    // store the same.
    if (!priv.empty())
    {
        if (groups.size() != 0)
        {
            groups += ",";
        }
        groups += priv;
    }
    try
    {
        executeUserModify(userName.c_str(), groups.c_str(), sshRequested);
    }
    catch (const InternalFailure& e)
    {
        lg2::error(
            "Unable to modify user privilege / groups for user '{USERNAME}'",
            "USERNAME", userName);
        elog<InternalFailure>();
    }

    std::sort(groupNames.begin(), groupNames.end());
    usersList[userName]->setUserGroups(groupNames);
    usersList[userName]->setUserPrivilege(priv);
    lg2::info("User '{USERNAME}' groups / privilege updated successfully",
              "USERNAME", userName);
}

uint8_t UserMgr::minPasswordLength(uint8_t value)
{
    if (value == AccountPolicyIface::minPasswordLength())
    {
        return value;
    }
    if (value < minPasswdLength || value > maxPasswdLength)
    {
        std::string valueStr = std::to_string(value);
        lg2::error("Attempting to set minPasswordLength to {VALUE}, less than "
                   "{MINPASSWORDLENGTH} or greater than {MAXPASSWORDLENGTH}",
                   "VALUE", value, "MINPASSWORDLENGTH", minPasswdLength,
                   "MAXPASSWORDLENGTH", maxPasswdLength);
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("minPasswordLength"),
                              Argument::ARGUMENT_VALUE(valueStr.data()));
    }
    if (setPamModuleConfValue(pwQualityConfigFile, minPasswdLenProp,
                              std::to_string(value)) != success)
    {
        lg2::error("Unable to set minPasswordLength to {VALUE}", "VALUE",
                   value);
        elog<InternalFailure>();
    }
    return AccountPolicyIface::minPasswordLength(value);
}

uint8_t UserMgr::rememberOldPasswordTimes(uint8_t value)
{
    if (value == AccountPolicyIface::rememberOldPasswordTimes())
    {
        return value;
    }
    if (setPamModuleConfValue(pwHistoryConfigFile, remOldPasswdCount,
                              std::to_string(value)) != success)
    {
        lg2::error("Unable to set rememberOldPasswordTimes to {VALUE}", "VALUE",
                   value);
        elog<InternalFailure>();
    }
    return AccountPolicyIface::rememberOldPasswordTimes(value);
}

uint16_t UserMgr::maxLoginAttemptBeforeLockout(uint16_t value)
{
    if (value == AccountPolicyIface::maxLoginAttemptBeforeLockout())
    {
        return value;
    }
    if (setPamModuleConfValue(faillockConfigFile, maxFailedAttempt,
                              std::to_string(value)) != success)
    {
        lg2::error("Unable to set maxLoginAttemptBeforeLockout to {VALUE}",
                   "VALUE", value);
        elog<InternalFailure>();
    }
    return AccountPolicyIface::maxLoginAttemptBeforeLockout(value);
}

uint32_t UserMgr::accountUnlockTimeout(uint32_t value)
{
    if (value == AccountPolicyIface::accountUnlockTimeout())
    {
        return value;
    }
    if (setPamModuleConfValue(faillockConfigFile, unlockTimeout,
                              std::to_string(value)) != success)
    {
        lg2::error("Unable to set accountUnlockTimeout to {VALUE}", "VALUE",
                   value);
        elog<InternalFailure>();
    }
    return AccountPolicyIface::accountUnlockTimeout(value);
}

int UserMgr::getPamModuleConfValue(const std::string& confFile,
                                   const std::string& argName,
                                   std::string& argValue)
{
    std::ifstream fileToRead(confFile, std::ios::in);
    if (!fileToRead.is_open())
    {
        lg2::error("Failed to open pam configuration file {FILENAME}",
                   "FILENAME", confFile);
        return failure;
    }
    std::string line;
    while (getline(fileToRead, line))
    {
        std::string_view parseLine{line};
        const size_t commentPos = line.find('#');
        if (commentPos != std::string::npos)
        {
            // skip comments section starting with #
            if (commentPos == 0)
            {
                continue;
            }
            // Ignore comments after meaningful content.
            parseLine = parseLine.substr(0, commentPos);
        }

        auto valueRange = findPamArgValueRange(parseLine, argName);
        if (valueRange.has_value())
        {
            argValue = line.substr(valueRange->first,
                                   valueRange->second - valueRange->first);
            return success;
        }
    }
    return failure;
}

int UserMgr::setPamModuleConfValue(const std::string& confFile,
                                   const std::string& argName,
                                   const std::string& argValue, bool createNew)
{
    std::string tmpConfFile = confFile + "_tmp";
    if (createNew && !std::filesystem::exists(confFile))
    {
        std::ofstream newConfFile(confFile);
        if (!newConfFile.is_open())
        {
            lg2::error("Failed to create configuration file {FILENAME}",
                       "FILENAME", confFile);
            return failure;
        }
    }
    std::ifstream fileToRead(confFile, std::ios::in);
    std::ofstream fileToWrite(tmpConfFile, std::ios::out);
    if (!fileToRead.is_open() || !fileToWrite.is_open())
    {
        lg2::error("Failed to open pam configuration file {FILENAME}",
                   "FILENAME", confFile);
        // Delete the unused tmp file
        if (std::remove(tmpConfFile.c_str()) != 0)
        {
            lg2::error("Failed to remove temporary file {TMPFILE}: {ERROR}",
                       "TMPFILE", tmpConfFile, "ERROR", strerror(errno));
        }
        return failure;
    }
    std::string line;
    bool found = false;
    while (getline(fileToRead, line))
    {
        std::string_view parseLine{line};
        const size_t commentPos = line.find('#');
        if (commentPos != std::string::npos)
        {
            // skip comments section starting with #
            if (commentPos == 0)
            {
                fileToWrite << line << "\n";
                continue;
            }
            // Ignore comments after meaningful content.
            parseLine = parseLine.substr(0, commentPos);
        }

        auto valueRange = findPamArgValueRange(parseLine, argName);
        if (valueRange.has_value())
        {
            fileToWrite << line.substr(0, valueRange->first) << argValue
                        << line.substr(valueRange->second) << "\n";
            found = true;
            continue;
        }
        fileToWrite << line << "\n";
    }
    if (createNew && !found)
    {
        fileToWrite << argName << '=' << argValue << "\n";
        found = true;
    }
    fileToWrite.close();
    fileToRead.close();
    if (found)
    {
        if (std::rename(tmpConfFile.c_str(), confFile.c_str()) == 0)
        {
            return success;
        }
    }
    // No changes, so delete the unused tmp file
    if (std::remove(tmpConfFile.c_str()) != 0)
    {
        lg2::error("Failed to remove temporary file {TMPFILE}: {ERROR}",
                   "TMPFILE", tmpConfFile, "ERROR", strerror(errno));
    }
    return failure;
}

void UserMgr::userEnable(const std::string& userName, bool enabled)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    throwForUserDoesNotExist(userName);
    try
    {
        executeUserModifyUserEnable(userName.c_str(), enabled);
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Unable to modify user enabled state for '{USERNAME}'",
                   "USERNAME", userName);
        elog<InternalFailure>();
    }

    usersList[userName]->setUserEnabled(enabled);
    lg2::info("User '{USERNAME}' has been {STATUS}", "USERNAME", userName,
              "STATUS", enabled ? "Enabled" : "Disabled");
}

/**
 * faillock app will provide the user failed login list with when the attempt
 * was made, the type, the source, and if it's valid.
 *
 * Valid in this case means that the attempt was made within the fail_interval
 * time. So, we can check this list for the number of valid entries (lines
 * ending with 'V') compared to the maximum allowed to determine if the user is
 * locked out.
 *
 * This data is only refreshed when an attempt is made, so if the user appears
 * to be locked out, we must also check if the most recent attempt was older
 * than the unlock_time to know if the user has since been unlocked.
 **/
bool UserMgr::parseFaillockForLockout(
    const std::vector<std::string>& faillockOutput)
{
    uint16_t failAttempts = 0;
    time_t lastFailedAttempt{};
    for (const std::string& line : faillockOutput)
    {
        if (!line.ends_with("V"))
        {
            continue;
        }

        // Count this failed attempt
        failAttempts++;

        // Update the last attempt time
        // First get the "when" which is the first two words (date and time)
        size_t pos = line.find(" ");
        if (pos == std::string::npos)
        {
            continue;
        }
        pos = line.find(" ", pos + 1);
        if (pos == std::string::npos)
        {
            continue;
        }
        std::string failDateTime = line.substr(0, pos);

        // NOTE: Cannot use std::get_time() here as the implementation of %y in
        // libstdc++ does not match POSIX strptime() before gcc 12.1.0
        // https://gcc.gnu.org/git/?p=gcc.git;a=commit;h=a8d3c98746098e2784be7144c1ccc9fcc34a0888
        std::tm tmStruct = {};
        if (!strptime(failDateTime.c_str(), "%F %T", &tmStruct))
        {
            lg2::error("Failed to parse latest failure date/time");
            elog<InternalFailure>();
        }

        time_t failTimestamp = std::mktime(&tmStruct);
        lastFailedAttempt = std::max(failTimestamp, lastFailedAttempt);
    }

    if (failAttempts < AccountPolicyIface::maxLoginAttemptBeforeLockout())
    {
        return false;
    }
    uint32_t unlockTimeoutSecs = AccountPolicyIface::accountUnlockTimeout();
    if (unlockTimeoutSecs == 0)
    {
        return true;
    }
    if (lastFailedAttempt + static_cast<time_t>(unlockTimeoutSecs) <=
        std::time(nullptr))
    {
        return false;
    }

    return true;
}

bool UserMgr::userLockedForFailedAttempt(const std::string& userName)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    if (AccountPolicyIface::maxLoginAttemptBeforeLockout() == 0)
    {
        return false;
    }

    std::vector<std::string> output;
    try
    {
        output = getFailedAttempt(userName.c_str());
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Unable to read login failure counter");
        elog<InternalFailure>();
    }

    return parseFaillockForLockout(output);
}

bool UserMgr::userLockedForFailedAttempt(const std::string& userName,
                                         const bool& value)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    if (value)
    {
        return userLockedForFailedAttempt(userName);
    }

    try
    {
        // Clear user fail records
        executeUserClearFailRecords(userName.c_str());
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Unable to reset login failure counter");
        elog<InternalFailure>();
    }

    return userLockedForFailedAttempt(userName);
}

bool UserMgr::userPasswordExpired(const std::string& userName)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};

    struct spwd spwd{};
    struct spwd* spwdPtr = nullptr;
    auto buflen = sysconf(_SC_GETPW_R_SIZE_MAX);
    if (buflen <= 0)
    {
        // Use a default size if there is no hard limit suggested by sysconf()
        buflen = 1024;
    }
    std::vector<char> buffer(buflen);
    auto status =
        getspnam_r(userName.c_str(), &spwd, buffer.data(), buflen, &spwdPtr);
    // On success, getspnam_r() returns zero, and sets *spwdPtr to spwd.
    // If no matching password record was found, these functions return 0
    // and store NULL in *spwdPtr
    if ((status == 0) && (&spwd == spwdPtr))
    {
        // Determine password validity per "chage" docs, where:
        //   spwd.sp_lstchg == 0 means password is expired, and
        //   spwd.sp_max == -1 means the password does not expire.
        long today = static_cast<long>(time(nullptr)) / secondsPerDay;
        if ((spwd.sp_lstchg == 0) ||
            ((spwd.sp_max != -1) && ((spwd.sp_max + spwd.sp_lstchg) < today)))
        {
            return true;
        }
    }
    else
    {
        // User entry is missing in /etc/shadow, indicating no SHA password.
        // Treat this as new user without password entry in /etc/shadow
        // TODO: Add property to indicate user password was not set yet
        // https://github.com/openbmc/phosphor-user-manager/issues/8
        return false;
    }

    return false;
}

void UserMgr::userPasswordExpired(const std::string& userName, bool value)
{
    throwForUidZero(userName);

    if (!value)
    {
        elog<NotAllowed>(
            NotAllowedArgument::REASON("Unexpiring password is not allowed"));
    }
    else
    {
        executeCmd("/usr/bin/chage", "--lastday", "0", userName.c_str());
    }
}

UserSSHLists UserMgr::getUserAndSshGrpList()
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};

    std::vector<std::string> userList;
    std::vector<std::string> sshUsersList;
    struct passwd pw, *pwp = nullptr;
    std::array<char, 1024> buffer{};

    phosphor::user::File passwd(passwdFileName, "r");
    if ((passwd)() == NULL)
    {
        lg2::error("Error opening {FILENAME}", "FILENAME", passwdFileName);
        elog<InternalFailure>();
    }

    while (true)
    {
        auto r = fgetpwent_r((passwd)(), &pw, buffer.data(), buffer.max_size(),
                             &pwp);
        if ((r != 0) || (pwp == NULL))
        {
            // Any error, break the loop.
            break;
        }
#ifdef ENABLE_ROOT_USER_MGMT
        // Add all users whose UID >= 1000 and < 65534
        // and special UID 0.
        if ((pwp->pw_uid == 0) ||
            ((pwp->pw_uid >= 1000) && (pwp->pw_uid < 65534)))
#else
        // Add all users whose UID >=1000 and < 65534
        if ((pwp->pw_uid >= 1000) && (pwp->pw_uid < 65534))
#endif
        {
            std::string userName(pwp->pw_name);
            userList.emplace_back(userName);

            // ssh doesn't have separate group. Check login shell entry to
            // get all users list which are member of ssh group.
            std::string loginShell(pwp->pw_shell);
            if (loginShell == "/bin/sh")
            {
                sshUsersList.emplace_back(userName);
            }
        }
    }
    endpwent();
    return std::make_pair(std::move(userList), std::move(sshUsersList));
}

size_t UserMgr::getIpmiUsersCount()
{
    std::vector<std::string> userList = getUsersInGroup("ipmi");
    return userList.size();
}

size_t UserMgr::getNonIpmiUsersCount()
{
    std::vector<std::string> ipmiUsers = getUsersInGroup("ipmi");
    return usersList.size() - ipmiUsers.size();
}

bool UserMgr::isUserEnabled(const std::string& userName)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    std::array<char, 4096> buffer{};
    struct spwd spwd;
    struct spwd* resultPtr = nullptr;
    int status = getspnam_r(userName.c_str(), &spwd, buffer.data(),
                            buffer.max_size(), &resultPtr);
    if (!status && (&spwd == resultPtr))
    {
        // according to chage/usermod code -1 means that account does not expire
        // https://github.com/shadow-maint/shadow/blob/7a796897e52293efe9e210ab8da32b7aefe65591/src/chage.c
        if (resultPtr->sp_expire < 0)
        {
            return true;
        }

        // check account expiration date against current date
        if (resultPtr->sp_expire > currentDate())
        {
            return true;
        }

        return false;
    }
    return false; // assume user is disabled for any error.
}

std::vector<std::string> UserMgr::getUsersInGroup(const std::string& groupName)
{
    std::vector<std::string> usersInGroup;

    auto groupInfo = getSystemGroup(groupName);
    if (groupInfo == nullptr)
    {
        lg2::error("Group '{GROUPNAME}' not found", "GROUPNAME", groupName);
        // Don't throw error, just return empty userList - fallback
        return usersInGroup;
    }

    for (char** mem = groupInfo->grp.gr_mem; mem != nullptr && *mem != nullptr;
         ++mem)
    {
        usersInGroup.emplace_back(*mem);
    }
    return usersInGroup;
}

DbusUserObj UserMgr::getPrivilegeMapperObject(void)
{
    DbusUserObj objects;
    try
    {
        std::string basePath = "/xyz/openbmc_project/user/ldap/openldap";
        std::string interface = "xyz.openbmc_project.User.Ldap.Config";

        auto ldapMgmtService =
            getServiceName(std::move(basePath), std::move(interface));
        auto method = bus.new_method_call(
            ldapMgmtService.c_str(), ldapMgrObjBasePath,
            "org.freedesktop.DBus.ObjectManager", "GetManagedObjects");

        auto reply = bus.call(method);
        reply.read(objects);
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Unable to get the User Service: {ERR}", "ERR", e);
        throw;
    }
    catch (const sdbusplus::exception_t& e)
    {
        lg2::error("Failed to execute GetManagedObjects at {PATH}: {ERR}",
                   "PATH", ldapMgrObjBasePath, "ERR", e);
        throw;
    }
    return objects;
}

std::string UserMgr::getServiceName(std::string&& path, std::string&& intf)
{
    auto mapperCall = bus.new_method_call(objMapperService, objMapperPath,
                                          objMapperInterface, "GetObject");

    mapperCall.append(std::move(path));
    mapperCall.append(std::vector<std::string>({std::move(intf)}));

    std::map<std::string, std::vector<std::string>> mapperResponse;
    try
    {
        auto mapperResponseMsg = bus.call(mapperCall);
        mapperResponseMsg.read(mapperResponse);
    }
    catch (const sdbusplus::exception_t& e)
    {
        lg2::error("Error in mapper call: {ERROR}", "ERROR", e.what());
        elog<InternalFailure>();
    }

    if (mapperResponse.begin() == mapperResponse.end())
    {
        lg2::error("Invalid response from mapper");
        elog<InternalFailure>();
    }

    return mapperResponse.begin()->first;
}

gid_t UserMgr::getPrimaryGroup(const std::string& userName) const
{
    auto systemUser = getSystemUser(userName);
    if (systemUser)
    {
        return systemUser->pwd.pw_gid;
    }

    lg2::error("User {USERNAME} does not exist", "USERNAME", userName);
    elog<UserNameDoesNotExist>();
}

bool UserMgr::isGroupMember(const std::string& userName, gid_t primaryGid,
                            const std::string& groupName) const
{
    auto groupInfo = getSystemGroup(groupName);
    if (groupInfo == nullptr)
    {
        return false;
    }

    const struct group& grp = groupInfo->grp;
    if (primaryGid == grp.gr_gid)
    {
        return true;
    }

    for (auto i = 0; grp.gr_mem && grp.gr_mem[i]; ++i)
    {
        if (userName == grp.gr_mem[i])
        {
            return true;
        }
    }

    return false;
}

void UserMgr::ensurePredefinedGroupsExist()
{
    for (const char* group : predefinedGroups)
    {
        int status = 0;
        if (getSystemGroup(group, &status) != nullptr)
        {
            // Group already present on the system.
            continue;
        }
        if (status != 0 && status != ENOENT && status != ESRCH)
        {
            // A non-zero status other than "not found" is a lookup error, so
            // we can't safely conclude the group is missing - skip it.
            lg2::error("Failed to look up predefined group '{GROUP}': {STATUS}",
                       "GROUP", group, "STATUS", status);
            continue;
        }

        // Either status == 0 with a null result, or ENOENT/ESRCH -> the group
        // does not exist on the system.
        lg2::info("Predefined group '{GROUP}' is missing, creating it", "GROUP",
                  group);
        try
        {
            executeGroupCreation(group);
        }
        catch (const InternalFailure&)
        {
            lg2::error("Failed to create predefined group '{GROUP}'", "GROUP",
                       group);
        }
    }
}

void UserMgr::executeGroupCreation(const char* groupName)
{
    executeCmd("/usr/sbin/groupadd", groupName);
}

void UserMgr::executeGroupDeletion(const char* groupName)
{
    executeCmd("/usr/sbin/groupdel", groupName);
}

UserInfoMap UserMgr::getUserInfo(std::string userName)
{
    using UserType =
        sdbusplus::common::xyz::openbmc_project::user::Manager::UserType;
    using sdbusplus::common::xyz::openbmc_project::user::convertForMessage;
    UserInfoMap userInfo;
    // Check whether the given user is local user or not.
    if (isUserExist(userName))
    {
        const auto& user = usersList[userName];
        userInfo.emplace("UserPrivilege", user.get()->userPrivilege());
        userInfo.emplace("UserGroups", user.get()->userGroups());
        userInfo.emplace("UserEnabled", user.get()->userEnabled());
        userInfo.emplace("UserLockedForFailedAttempt",
                         user.get()->userLockedForFailedAttempt());
        userInfo.emplace("UserPasswordExpired",
                         user.get()->userPasswordExpired());
        userInfo.emplace("TOTPSecretkeyRequired",
                         user.get()->secretKeyGenerationRequired());
        userInfo.emplace("PasswordExpiration",
                         user.get()->passwordExpiration());
        userInfo.emplace("RemoteUser", false);
        userInfo.emplace("UserType", convertForMessage(UserType::Internal));
    }
    else
    {
        auto primaryGid = getPrimaryGroup(userName);

        DbusUserObj objects = getPrivilegeMapperObject();

        try
        {
            std::string ldapConfigPath;
            std::string userPrivilege;
            for (const auto& [objPath, interfaces] : objects)
            {
                auto it = interfaces.find("xyz.openbmc_project.Object.Enable");
                if (it != interfaces.end())
                {
                    auto propIt = it->second.find("Enabled");
                    if (propIt != it->second.end() &&
                        std::get<bool>(propIt->second))
                    {
                        ldapConfigPath = objPath.str + '/';
                        break;
                    }
                }
            }

            if (ldapConfigPath.empty())
            {
                return userInfo;
            }

            if (ldapConfigPath.find("active_directory") != std::string::npos)
            {
                userInfo.emplace("UserType", convertForMessage(UserType::AD));
            }
            else if (ldapConfigPath.find("openldap") != std::string::npos)
            {
                userInfo.emplace("UserType", convertForMessage(UserType::LDAP));
            }

            for (const auto& [objPath, interfaces] : objects)
            {
                if (!objPath.str.starts_with(ldapConfigPath))
                {
                    continue;
                }

                auto it = interfaces.find(
                    "xyz.openbmc_project.User.PrivilegeMapperEntry");
                if (it != interfaces.end())
                {
                    std::string privilege;
                    std::string groupName;

                    for (const auto& [propName, propValue] : it->second)
                    {
                        if (propName == "GroupName")
                        {
                            groupName = std::get<std::string>(propValue);
                        }
                        else if (propName == "Privilege")
                        {
                            privilege = std::get<std::string>(propValue);
                        }
                    }

                    if (!groupName.empty() && !privilege.empty() &&
                        isGroupMember(userName, primaryGid, groupName))
                    {
                        userPrivilege = privilege;
                        break;
                    }
                }
                if (!userPrivilege.empty())
                {
                    break;
                }
            }

            if (userPrivilege.empty())
            {
                lg2::warning("LDAP group privilege mapping does not exist");
            }
            userInfo.emplace("UserPrivilege", userPrivilege);
        }
        catch (const std::bad_variant_access& e)
        {
            lg2::error("Error while accessing variant: {ERR}", "ERR", e);
            elog<InternalFailure>();
        }
        userInfo.emplace("RemoteUser", true);
    }

    return userInfo;
}

void UserMgr::initializeAccountPolicy()
{
    std::string valueStr;
    auto value = minPasswdLength;
    if (getPamModuleConfValue(pwQualityConfigFile, minPasswdLenProp,
                              valueStr) != success)
    {
        AccountPolicyIface::minPasswordLength(minPasswdLength);
    }
    else
    {
        try
        {
            value = parseUnsignedConfigValue<decltype(value)>(valueStr);
        }
        catch (const std::exception& e)
        {
            lg2::error("Exception for MinPasswordLength: {ERR}", "ERR", e);
            throw;
        }
        AccountPolicyIface::minPasswordLength(value);
    }
    valueStr.clear();
    if (getPamModuleConfValue(pwHistoryConfigFile, remOldPasswdCount,
                              valueStr) != success)
    {
        AccountPolicyIface::rememberOldPasswordTimes(0);
    }
    else
    {
        try
        {
            value = parseUnsignedConfigValue<decltype(value)>(valueStr);
        }
        catch (const std::exception& e)
        {
            lg2::error("Exception for RememberOldPasswordTimes: {ERR}", "ERR",
                       e);
            throw;
        }
        AccountPolicyIface::rememberOldPasswordTimes(value);
    }
    valueStr.clear();
    if (getPamModuleConfValue(faillockConfigFile, maxFailedAttempt, valueStr) !=
        success)
    {
        AccountPolicyIface::maxLoginAttemptBeforeLockout(0);
    }
    else
    {
        uint16_t value16 = 0;
        try
        {
            value16 = parseUnsignedConfigValue<decltype(value16)>(valueStr);
        }
        catch (const std::exception& e)
        {
            lg2::error(
                "Failed to parse lockout policy {KEY} value '{VALUE}' from "
                "{FILE}: {ERR}",
                "KEY", maxFailedAttempt, "VALUE", valueStr, "FILE",
                faillockConfigFile, "ERR", e);
            throw;
        }
        AccountPolicyIface::maxLoginAttemptBeforeLockout(value16);
    }
    valueStr.clear();
    if (getPamModuleConfValue(faillockConfigFile, unlockTimeout, valueStr) !=
        success)
    {
        AccountPolicyIface::accountUnlockTimeout(0);
    }
    else
    {
        uint32_t value32 = 0;
        try
        {
            value32 = parseUnsignedConfigValue<decltype(value32)>(valueStr);
        }
        catch (const std::exception& e)
        {
            lg2::error(
                "Failed to parse lockout policy {KEY} value '{VALUE}' from "
                "{FILE}: {ERR}",
                "KEY", unlockTimeout, "VALUE", valueStr, "FILE",
                faillockConfigFile, "ERR", e);
            throw;
        }
        AccountPolicyIface::accountUnlockTimeout(value32);
    }
}

#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
void UserMgr::initializeCredentialBootstraping()
{
    std::string valueStr;
    bool enabledAfterReset = false;
    bool enabled = false;
    auto role = CredentialBootstrapping::Role::Administrator;
    enabledAfterReset = true;
    enabled = true;

    if (getPamModuleConfValue(userManagerConf, enableAfterResetProperty,
                              valueStr) == success)
    {
        enabledAfterReset = valueStr == "true";
    }
    else if (setPamModuleConfValue(userManagerConf, enableAfterResetProperty,
                                   enabledAfterReset ? "true" : "false",
                                   true) != success)
    {
        lg2::error("Failed to persist {PROPERTY}", "PROPERTY",
                   enableAfterResetProperty);
    }

    if (getPamModuleConfValue(userManagerConf,
                              credentialBootstrappingEnabledProperty,
                              valueStr) == success)
    {
        enabled = valueStr == "true";
    }
    else if (setPamModuleConfValue(userManagerConf,
                                   credentialBootstrappingEnabledProperty,
                                   enabled ? "true" : "false", true) != success)
    {
        lg2::error("Failed to persist {PROPERTY}", "PROPERTY",
                   credentialBootstrappingEnabledProperty);
    }

    if (getPamModuleConfValue(userManagerConf,
                              credentialBootstrappingRoleProperty, valueStr) ==
            success &&
        roleIdFromPrivilege.contains(valueStr))
    {
        role = roleIdFromPrivilege.at(valueStr);
    }
    else if (setPamModuleConfValue(
                 userManagerConf, credentialBootstrappingRoleProperty,
                 privilegeFromRoleId.at(role), true) != success)
    {
        lg2::error("Failed to persist {PROPERTY}", "PROPERTY",
                   credentialBootstrappingRoleProperty);
    }

    CredentialBootstrapping::enableAfterReset(enabledAfterReset);
    CredentialBootstrapping::credentialBootstrappingEnabled(enabled);
    CredentialBootstrapping::credentialBootstrappingRole(role);
}
#endif

void UserMgr::initUserObjects()
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    std::vector<std::string> userNameList;
    std::vector<std::string> sshGrpUsersList;
    std::vector<std::string> bootStrapList{};
    UserSSHLists userSSHLists = getUserAndSshGrpList();
    userNameList = std::move(userSSHLists.first);
    sshGrpUsersList = std::move(userSSHLists.second);

    if (!userNameList.empty())
    {
        std::map<std::string, std::vector<std::string>> groupLists;
        // We only track users that are in the |predefinedGroups|
        // The other groups don't contain real BMC users.
        for (const char* grp : predefinedGroups)
        {
            if (grp == grpSsh)
            {
                groupLists.emplace(grp, sshGrpUsersList);
            }
            else
            {
                std::vector<std::string> grpUsersList = getUsersInGroup(grp);
                groupLists.emplace(grp, grpUsersList);
            }
        }
        for (auto& grp : privMgr)
        {
            std::vector<std::string> grpUsersList = getUsersInGroup(grp);
            groupLists.emplace(grp, grpUsersList);
        }

        for (auto& user : userNameList)
        {
            std::string valueStr;
            auto ret =
                getPamModuleConfValue(bootStrapStateFile, user, valueStr);
            /**
             * The bootStrap account will have the configuration
             * `<UserName>=true` in `/etc/bootStrap.conf` to identify that is
             * bootStrap account.
             **/
            if (ret == success && valueStr == "true")
            {
                bootStrapList.emplace_back(user);
            }

            std::vector<std::string> userGroups;
            std::string userPriv;
            for (const auto& grp : groupLists)
            {
                std::vector<std::string> tempGrp = grp.second;
                if (std::find(tempGrp.begin(), tempGrp.end(), user) !=
                    tempGrp.end())
                {
                    if (std::find(privMgr.begin(), privMgr.end(), grp.first) !=
                        privMgr.end())
                    {
                        userPriv = grp.first;
                    }
                    else
                    {
                        userGroups.emplace_back(grp.first);
                    }
                }
            }
            // Add user objects to the Users path.
            sdbusplus::object_path tempObjPath(usersObjPath);
            tempObjPath /= user;
            std::string objPath(tempObjPath);
            std::sort(userGroups.begin(), userGroups.end());

            usersList.emplace(user, std::make_unique<phosphor::user::Users>(
                                        bus, objPath.c_str(), userGroups,
                                        userPriv, isUserEnabled(user),
                                        getPasswordExpiration(user), *this));
        }

        for (auto& name : bootStrapList)
        {
            deleteUser(name);
        }
    }
}

void UserMgr::load()
{
    std::optional<std::string> authTypeStr;
    if (std::filesystem::exists(mfaConfPath) && serializer.load())
    {
        serializer.deserialize("authtype", authTypeStr);
    }
    auto authType =
        authTypeStr.transform(MultiFactorAuthConfiguration::convertStringToType)
            .value_or(std::optional(MultiFactorAuthType::None));
    if (authType)
    {
        enabled(*authType, true);
    }
}

UserMgr::UserMgr(sdbusplus::bus_t& bus, const char* path) :
    Ifaces(bus, path, Ifaces::action::defer_emit), bus(bus), path(path),
    serializer(mfaConfPath), faillockConfigFile(defaultFaillockConfigFile),
    pwHistoryConfigFile(defaultPWHistoryConfigFile),
    pwQualityConfigFile(defaultPWQualityConfigFile),
    loginDefsFile(defaultLoginDefsFile), bootStrapStateFile(userManagerConf),
    hostTransitionMatch(
        bus,
        rules::type::signal() + rules::member("PropertiesChanged") +
            rules::interface("org.freedesktop.DBus.Properties") +
            rules::path(hostStatePath) + rules::argN(0, hostStateInterface),
        std::bind(&UserMgr::onPowerChanged, this, std::placeholders::_1)),
    loginDefsPassMaxDays(passMaxDaysFallback)
{
    UserMgrIface::allPrivileges(privMgr);
    // Make sure every predefined group actually exists on the system before
    // we read the group database (e.g. a firmware update may have added a new
    // predefined group that the persistent /etc/group overlay still shadows).
    ensurePredefinedGroupsExist();
    groupsMgr = readAllGroupsOnSystem();
    std::sort(groupsMgr.begin(), groupsMgr.end());
    UserMgrIface::allGroups(groupsMgr);
    initializeAccountPolicy();
    loginDefsPassMaxDays = readLoginDefsPassMaxDays();
#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
    initializeCredentialBootstraping();
#endif
    load();
    initUserObjects();
    // emit the signal
    this->emit_object_added();
}

void UserMgr::executeUserAdd(const char* userName, const char* groups,
                             bool sshRequested, bool enabled)
{
    // set EXPIRE_DATE to 0 to disable user, PAM takes 0 as expire on
    // 1970-01-01, that's an implementation-defined behavior
    executeCmd("/usr/sbin/useradd", userName, "-G", groups, "-m", "-N", "-s",
               (sshRequested ? "/bin/sh" : "/sbin/nologin"), "-e",
               (enabled ? "" : "1970-01-01"));
}

void UserMgr::executeUserDelete(const char* userName)
{
    executeCmd("/usr/sbin/userdel", userName, "-r", "-f");
}

void UserMgr::executeUserClearFailRecords(const char* userName)
{
    executeCmd("/usr/sbin/faillock", "--user", userName, "--reset");
}

void UserMgr::executeUserRename(const char* userName, const char* newUserName)
{
    std::string newHomeDir = "/home/";
    newHomeDir += newUserName;
    executeCmd("/usr/sbin/usermod", "-l", newUserName, userName, "-d",
               newHomeDir.c_str(), "-m");
}

void UserMgr::executeUserModify(const char* userName, const char* newGroups,
                                bool sshRequested)
{
    executeCmd("/usr/sbin/usermod", userName, "-G", newGroups, "-s",
               (sshRequested ? "/bin/sh" : "/sbin/nologin"));
}

void UserMgr::executeUserModifyUserEnable(const char* userName, bool enabled)
{
    // set EXPIRE_DATE to 0 to disable user, PAM takes 0 as expire on
    // 1970-01-01, that's an implementation-defined behavior
    executeCmd("/usr/sbin/usermod", userName, "-e",
               (enabled ? "" : "1970-01-01"));
}

std::vector<std::string> UserMgr::getFailedAttempt(const char* userName)
{
    return executeCmd("/usr/sbin/faillock", "--user", userName);
}

MultiFactorAuthType UserMgr::enabled(MultiFactorAuthType value, bool skipSignal)
{
    if (value == enabled())
    {
        return value;
    }
    switch (value)
    {
        case MultiFactorAuthType::None:
            for (auto type : {MultiFactorAuthType::GoogleAuthenticator})
            {
                for (auto& u : usersList)
                {
                    u.second->enableMultiFactorAuth(type, false);
                }
            }
            break;
        default:
            for (auto& u : usersList)
            {
                u.second->enableMultiFactorAuth(value, true);
            }
            break;
    }
    serializer.serialize(
        "authtype", MultiFactorAuthConfiguration::convertTypeToString(value));
    serializer.store();
    return MultiFactorAuthConfigurationIface::enabled(value, skipSignal);
}

bool UserMgr::secretKeyRequired(std::string userName)
{
    if (usersList.contains(userName))
    {
        return usersList[userName]->secretKeyGenerationRequired();
    }
    return false;
}

#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
bool UserMgr::enableAfterReset(bool value)
{
    if (setPamModuleConfValue(userManagerConf, enableAfterResetProperty,
                              value ? "true" : "false", true) != success)
    {
        lg2::error("Failed to persist {PROPERTY}", "PROPERTY",
                   enableAfterResetProperty);
        return CredentialBootstrapping::enableAfterReset();
    }

    return CredentialBootstrapping::enableAfterReset(value);
}

bool UserMgr::credentialBootstrappingEnabled(bool value)
{
    if (setPamModuleConfValue(userManagerConf,
                              credentialBootstrappingEnabledProperty,
                              value ? "true" : "false", true) != success)
    {
        lg2::error("Failed to persist {PROPERTY}", "PROPERTY",
                   credentialBootstrappingEnabledProperty);
        return CredentialBootstrapping::credentialBootstrappingEnabled();
    }

    return CredentialBootstrapping::credentialBootstrappingEnabled(value);
}

CredentialBootstrapping::Role UserMgr::credentialBootstrappingRole(
    CredentialBootstrapping::Role value)
{
    if (!privilegeFromRoleId.contains(value))
    {
        lg2::error("Invalid setting for {PROPERTY}", "PROPERTY",
                   credentialBootstrappingRoleProperty);
        return CredentialBootstrapping::credentialBootstrappingRole();
    }

    if (setPamModuleConfValue(userManagerConf,
                              credentialBootstrappingRoleProperty,
                              privilegeFromRoleId.at(value), true) != success)
    {
        lg2::error("Failed to persist {PROPERTY}", "PROPERTY",
                   credentialBootstrappingRoleProperty);
        return CredentialBootstrapping::credentialBootstrappingRole();
    }

    return CredentialBootstrapping::credentialBootstrappingRole(value);
}
#endif

void UserMgr::executeUserPasswordExpiration(const char* userName,
                                            const long int passwordLastChange,
                                            const long int passwordAge) const
{
    executeCmd("/usr/bin/chage", userName, "--lastday",
               std::to_string(passwordLastChange).c_str(), "--maxdays",
               std::to_string(passwordAge).c_str());
}

long int UserMgr::readLoginDefsPassMaxDays() const
{
    std::ifstream f(loginDefsFile);
    if (!f.is_open())
    {
        lg2::error("Failed to open login.defs file {FILENAME}", "FILENAME",
                   loginDefsFile);
        return passMaxDaysFallback;
    }

    std::string line;
    while (std::getline(f, line))
    {
        // strip inline comments
        auto commentPos = line.find('#');
        if (commentPos != std::string::npos)
        {
            line = line.substr(0, commentPos);
        }

        std::istringstream iss(line);
        std::string key;
        long int value;
        if ((iss >> key >> value) && key == "PASS_MAX_DAYS")
        {
            if (value <= 0)
            {
                lg2::warning("PASS_MAX_DAYS value {VALUE} in {FILENAME} is not "
                             "positive, using fallback {FALLBACK}",
                             "VALUE", value, "FILENAME", loginDefsFile,
                             "FALLBACK", passMaxDaysFallback);
                return passMaxDaysFallback;
            }
            return value;
        }
    }

    return passMaxDaysFallback;
}

void UserMgr::getShadowData(const std::string& userName,
                            struct spwd& spwd) const
{
    struct spwd* p = nullptr;

    auto buflen = sysconf(_SC_GETPW_R_SIZE_MAX);
    if (buflen <= 0)
        buflen = 1024;

    std::vector<char> buffer(buflen);
    auto status =
        getspnam_r(userName.c_str(), &spwd, buffer.data(), buflen, &p);
    if (status)
    {
        lg2::warning("Failed to get shadow entry for the user {USER_NAME}",
                     "USER_NAME", userName.c_str());
        elog<InternalFailure>();
    }

    spwd.sp_namp = nullptr;
    spwd.sp_pwdp = nullptr;
}

uint64_t UserMgr::getPasswordExpiration(const std::string& userName) const
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    struct spwd spwd{};
    getShadowData(userName, spwd);

    // use default value for maximum password age to check that password
    // expiration was not specified
    if (spwd.sp_max == loginDefsPassMaxDays)
    {
        return getDefaultPasswordExpiration();
    }

    // process last change date and maximum password age according to
    // list_fields() in
    // https://github.com/shadow-maint/shadow/blob/7a796897e52293efe9e210ab8da32b7aefe65591/src/chage.c#L266

    // if last change is negative, then password does not exprire
    // if last change is positive and maximum password age is negative, then
    // password does not expire
    if (spwd.sp_lstchg < 0 || (spwd.sp_lstchg > 0 && spwd.sp_max < 0))
    {
        return getUnexpiringPasswordTime();
    }

    // if last change is 0, then password must be changed
    // https://linux.die.net/man/5/shadow assume its now
    if (spwd.sp_lstchg == 0)
    {
        using namespace std::chrono;
        return duration_cast<seconds>(system_clock::now().time_since_epoch())
            .count();
    }

    return daysToSeconds(static_cast<uint64_t>(spwd.sp_lstchg) + spwd.sp_max);
}

void UserMgr::setPasswordExpiration(const std::string& userName,
                                    const uint64_t value)
{
    setPasswordExpirationImpl(userName, value);

    lg2::info("User's '{USER_NAME}' password expiration updated successfully",
              "USER_NAME", userName.c_str());
}

void UserMgr::setPasswordExpirationImpl(const std::string& userName,
                                        const uint64_t value)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    const bool resetPasswordExpiration = (value == getUnexpiringPasswordTime());

    struct spwd spwd{};
    getShadowData(userName, spwd);

    // process last change date according to list_fields() in
    // https://github.com/shadow-maint/shadow/blob/7a796897e52293efe9e210ab8da32b7aefe65591/src/chage.c#L266

    long int lastChangeDate = spwd.sp_lstchg;
    if (lastChangeDate <= 0 && !resetPasswordExpiration)
    {
        // if last change is 0, then password must be changed
        // https://linux.die.net/man/5/shadow make last change value valid,
        // update it to today
        // if last change is negative, then password does not expire, update it
        // to today as well
        using namespace std::chrono;
        lastChangeDate =
            duration_cast<days>(system_clock::now().time_since_epoch()).count();
    }

    long int passwordAgeDays;
    if (resetPasswordExpiration)
    {
        // if password expiration must be reset, do it via last negative maximum
        // password age
        passwordAgeDays = getUnexpiringPasswordAge();
    }
    else
    {
        const uint64_t date = secondsToDays(value);
        const long int expirationDate =
            (date > std::numeric_limits<long int>::max())
                ? std::numeric_limits<long int>::max()
                : date;

        // if password expiration date is less than last change date, then this
        // leads to the situation when password age is negative, which in turn
        // is treated by system as password does not expire, hence treat such a
        // value of password expiration as invalid
        if (expirationDate < lastChangeDate)
        {
            lg2::error(
                "Password expiration date specified is less than password last change date for user '{USER_NAME}'",
                "USER_NAME", userName.c_str());
            elog<InvalidArgument>(
                Argument::ARGUMENT_NAME("User's password expiration date"),
                Argument::ARGUMENT_VALUE("less then last change date"));
        }

        // set password expiration via maximum password age
        passwordAgeDays = expirationDate - lastChangeDate;
    }

    try
    {
        executeUserPasswordExpiration(userName.c_str(), lastChangeDate,
                                      passwordAgeDays);
    }
    catch (const std::exception& e)
    {
        lg2::error("Unable to update user's '{USER_NAME}' password expiration",
                   "USER_NAME", userName.c_str());
        elog<InternalFailure>();
    }
}

void UserMgr::createUser2(std::string userName, UserCreateMap createProps)
{
    createUserImpl(userName, createProps);

    auto passwordExpiration = getDefaultPasswordExpiration();
    if (createProps.contains(UserProperty::PasswordExpiration))
        passwordExpiration =
            std::get<uint64_t>(createProps[UserProperty::PasswordExpiration]);

    // maximum value (default value of password expiration) means not to set
    // password expiration
    if (passwordExpiration != getDefaultPasswordExpiration())
    {
        try
        {
            setPasswordExpirationImpl(userName, passwordExpiration);
        }
        catch (const sdbusplus::exception::generated_exception& e2)
        {
            // delete user created by createUserImpl
            deleteUserImpl(userName);
            throw;
        }
        catch (const std::exception& e2)
        {
            // delete user created by createUserImpl
            deleteUserImpl(userName);
            lg2::error(
                "User's password expiration value is incorrect for user '{USER_NAME}'",
                "USER_NAME", userName.c_str());

            elog<InvalidArgument>(
                Argument::ARGUMENT_NAME("Password Expiration"),
                Argument::ARGUMENT_VALUE(
                    std::to_string(passwordExpiration).c_str()));
        }
    }

    lg2::info("User '{USERNAME}' created successfully", "USERNAME", userName);
}

int UserMgr::updateBootStrapState(const std::string& userName,
                                  const bool& bootStrapState)
{
    if (!usersList.contains(userName))
    {
        return failure;
    }

    if (setPamModuleConfValue(bootStrapStateFile, userName,
                              bootStrapState ? "true" : "false", true) !=
        success)
    {
        lg2::error(
            "Failed to backup the BootStrapAccount state {STATE} for user {NAME}",
            "STATE", bootStrapState, "NAME", userName);
        return failure;
    }

    return success;
}

#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
void UserMgr::removeAllBootStrapAccount()
{
    std::vector<std::string> listUsers{};
    for (auto& u : usersList)
    {
        listUsers.emplace_back(u.first);
    }

    for (auto& userName : listUsers)
    {
        const auto& user = usersList[userName];
        if (user.get()->bootStrapAccount())
        {
            deleteUser(userName);
        }
    }
}
#endif

void UserMgr::onPowerChanged(sdbusplus::message_t& message)
{
    std::string objectName;
    boost::container::flat_map<
        std::string, std::variant<std::string, bool, int64_t, uint64_t, double>>
        values;
    message.read(objectName, values);

    auto findState = values.find(currentHostStateProp);
    if (findState == values.end())
    {
        return;
    }

    auto state = std::get<std::string>(findState->second);
    if (!state.ends_with("xyz.openbmc_project.State.Host.HostState.Running"))
    {
#ifdef ENABLE_BOOTSTRAP_ACCOUNTS
        removeAllBootStrapAccount();
        initializeCredentialBootstraping();
#endif
    }
}

int UserMgr::removeConfKey(const std::string& confFile,
                           const std::string& argName)
{
    std::string tmpConfFile = confFile + "_tmp";
    std::ifstream fileToRead(confFile, std::ios::in);
    std::ofstream fileToWrite(tmpConfFile, std::ios::out);
    if (!fileToRead.is_open() || !fileToWrite.is_open())
    {
        lg2::error("Failed to open configuration file {FILENAME}", "FILENAME",
                   confFile);
        // Delete the unused tmp file
        std::remove(tmpConfFile.c_str());
        return failure;
    }
    std::string line;
    auto argSearch = argName + "=";
    bool found = false;
    while (getline(fileToRead, line))
    {
        if ((line.find(argSearch)) != std::string::npos)
        {
            found = true;
            continue;
        }
        fileToWrite << line << std::endl;
    }

    if (found)
    {
        if (std::rename(tmpConfFile.c_str(), confFile.c_str()) == 0)
        {
            return success;
        }
    }
    // No changes, so delete the unused tmp file
    std::remove(tmpConfFile.c_str());
    return failure;
}

} // namespace user
} // namespace phosphor

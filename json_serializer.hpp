#pragma once

#include <nlohmann/json.hpp>
#include <phosphor-logging/elog-errors.hpp>
#include <phosphor-logging/elog.hpp>
#include <phosphor-logging/lg2.hpp>

#include <filesystem>
#include <format>
#include <fstream>
#include <optional>
#include <ranges>
#include <string>
#include <utility>

class JsonSerializer
{
  public:
    explicit JsonSerializer(const std::string& path,
                            nlohmann::json js = nlohmann::json()) :
        mfaConfPath(path), jsonData(std::move(js))
    {}

    inline auto stringSplitter()
    {
        return std::views::split('/') | std::views::transform([](auto&& sub) {
                   return std::string(sub.begin(), sub.end());
               });
    }
    nlohmann::json makeJson(const std::string& key, const std::string& value)
    {
        auto keys = key | stringSplitter();
        std::vector v(keys.begin(), keys.end());
        auto rv = v | std::views::reverse;
        nlohmann::json init;
        init[rv.front()] = value;
        auto newJson = std::reduce(rv.begin() + 1, rv.end(), init,
                                   [](auto sofar, auto currentKey) {
                                       nlohmann::json j;
                                       j[currentKey] = sofar;
                                       return j;
                                   });
        return newJson;
    }
    std::optional<nlohmann::json> getLeafNode(const std::string_view keyPath)
    {
        try
        {
            auto keys = keyPath | stringSplitter();
            nlohmann::json current = jsonData;
            for (auto key : keys)
            {
                if (!current.is_object() || !current.contains(key))
                {
                    return std::nullopt;
                }
                current = current[key];
            }
            return current;
        }
        catch (const nlohmann::json::exception& e)
        {
            lg2::error("JSON error in getLeafNode: {MSG}", "MSG", e.what());
            return std::nullopt;
        }
    }
    void serialize(const std::string& key, const std::string& value)
    {
        jsonData.merge_patch(makeJson(key, value));
    }
    template <typename T>
    void deserialize(const std::string& key, T& value)
    {
        try
        {
            auto leaf = getLeafNode(key);
            if (!leaf)
            {
                return;
            }
            if (leaf->is_null())
            {
                // JSON null is a valid "absent" value for optional-like
                // outputs (e.g. bypassedprotocol); anything else keeps its
                // current value. The surrounding document is left alone.
                if constexpr (requires { value = std::nullopt; })
                {
                    value = std::nullopt;
                }
                return;
            }
            value = *leaf;
        }
        catch (const nlohmann::json::exception& e)
        {
            lg2::error("JSON error in deserialize: {MSG} for key {KEY}", "MSG",
                       e.what(), "KEY", key);
        }
    }
    void erase(std::string key)
    {
        try
        {
            if (jsonData.is_object() && jsonData.contains(key))
            {
                jsonData.erase(key);
            }
        }
        catch (const nlohmann::json::exception& e)
        {
            lg2::error("JSON error in erase: {MSG} for key {KEY}", "MSG",
                       e.what(), "KEY", key);
        }
    }
    bool store()
    {
        std::filesystem::path dir =
            std::filesystem::path(mfaConfPath).parent_path();

        // Check if the directory exists, and create it if it does not
        if (!dir.string().empty() && !std::filesystem::exists(dir))
        {
            std::error_code ec;
            if (!std::filesystem::create_directories(dir, ec))
            {
                lg2::error("Unable to create directory {DIR}", "DIR",
                           dir.string());
                return false;
            }
        }
        std::ofstream file(mfaConfPath.data());
        if (file.is_open())
        {
            file << jsonData.dump(4); // Pretty print with 4 spaces
            file.close();
            return true;
        }
        else
        {
            lg2::error("Unable to open file {FILENAME}", "FILENAME",
                       mfaConfPath);
            return false;
        }
    }
    bool load()
    {
        std::ifstream file(mfaConfPath.data());

        if (file.is_open())
        {
            try
            {
                file >> jsonData;
            }
            catch (const nlohmann::json::exception& e)
            {
                lg2::error("JSON error: {MSG} in file {FILENAME}", "MSG",
                           e.what(), "FILENAME", mfaConfPath);
                file.close();
                std::error_code ec;
                std::filesystem::remove(mfaConfPath, ec);
                jsonData = nlohmann::json::object();
                return false;
            }
            file.close();
            if (!jsonData.is_object())
            {
                lg2::error(
                    "JSON error: top-level value is not an object in file {FILENAME}",
                    "FILENAME", mfaConfPath);
                std::error_code ec;
                std::filesystem::remove(mfaConfPath, ec);
                jsonData = nlohmann::json::object();
                return false;
            }
            return true;
        }
        else
        {
            lg2::error("Unable to open file for reading {FILENAME}", "FILENAME",
                       mfaConfPath);
            return false;
        }
    }

  private:
    const std::string mfaConfPath;
    nlohmann::json jsonData;
};

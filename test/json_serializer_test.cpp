#include <unistd.h>

#include <json_serializer.hpp>

#include <filesystem>
#include <fstream>
#include <string>

#include <gtest/gtest.h>

namespace s = std::string_literals;

class JsonSerializerTest : public testing::Test
{
  protected:
    std::string test_file;

    void SetUp() override
    {
        char tmpTemplate[] = "/tmp/test_file_XXXXXX";
        int fd = mkstemp(tmpTemplate);
        if (fd == -1)
        {
            throw std::runtime_error("Failed to create temporary file.");
        }
        close(fd);
        test_file = tmpTemplate;
    }

    void TearDown() override
    {
        if (std::filesystem::exists(test_file))
        {
            std::filesystem::remove(test_file);
        }
    }
};

TEST_F(JsonSerializerTest, MakeJson)
{
    JsonSerializer s(test_file);
    nlohmann::json j = s.makeJson("foo/bar/baz", "value");
    EXPECT_EQ(j["foo"]["bar"]["baz"], "value");
}

TEST_F(JsonSerializerTest, SerializeDeserialize)
{
    JsonSerializer s(test_file);
    s.serialize("foo/bar/baz", "value");
    std::string value;
    s.deserialize("foo/bar/baz", value);
    EXPECT_EQ(value, "value");
}

TEST_F(JsonSerializerTest, StoreLoad)
{
    JsonSerializer s(test_file);
    s.serialize("foo/bar/baz", "value");
    s.store();

    // Create a new JsonSerializer instance to load from the same file
    // This simulates a fresh process loading the configuration
    JsonSerializer s2(test_file);
    s2.load();
    std::string value;
    s2.deserialize("foo/bar/baz", value);
    EXPECT_EQ(value, "value");
}

TEST_F(JsonSerializerTest, Erase)
{
    JsonSerializer s(test_file);
    s.serialize("foo/bar/baz", "value");
    // The current erase method only handles top-level keys.
    // Calling erase with a nested path like "foo/bar/baz" will not remove
    // "baz".
    s.erase("foo/bar/baz");
    s.store();

    // Verify that the value is still present because erase did not remove the
    // nested key.
    JsonSerializer s2(test_file);
    s2.load();
    std::string value;
    s2.deserialize("foo/bar/baz", value);
    EXPECT_EQ(value, "value"); // Expect original value to remain
}

TEST_F(JsonSerializerTest, GetLeafNode)
{
    JsonSerializer s(test_file);
    s.serialize("foo/bar/baz", "value");
    auto leaf = s.getLeafNode("foo/bar/baz");
    EXPECT_TRUE(leaf.has_value());
    if (leaf.has_value())
    {
        EXPECT_EQ(*leaf, "value");
    }

    leaf = s.getLeafNode("foo/bar/nonexistent");
    EXPECT_FALSE(leaf.has_value());
}

TEST_F(JsonSerializerTest, LoadInvalidJsonFile)
{
    // Ensure the file is empty or contains invalid JSON
    std::ofstream ofs(test_file, std::ios::trunc);
    ofs.close();

    JsonSerializer s(test_file);
    EXPECT_FALSE(s.load());
    EXPECT_FALSE(std::filesystem::exists(test_file));
}

TEST_F(JsonSerializerTest, LoadGarbledJsonFile)
{
    // Write a garbled JSON string to the file
    std::ofstream ofs(test_file);
    ofs << "{"; // Incomplete JSON object
    ofs.close();

    JsonSerializer s(test_file);
    EXPECT_FALSE(s.load());
    EXPECT_FALSE(std::filesystem::exists(test_file));
}

TEST_F(JsonSerializerTest, LoadValidJsonNonObjectFile)
{
    // Valid JSON but not an object: must not throw (used to be type_error),
    // must be treated as corrupt.
    for (const auto& content : {"\"just a string\"", "42", "[1, 2]", "null"})
    {
        std::ofstream ofs(test_file, std::ios::trunc);
        ofs << content;
        ofs.close();

        JsonSerializer s(test_file);
        EXPECT_NO_THROW(EXPECT_FALSE(s.load()));
        EXPECT_FALSE(std::filesystem::exists(test_file));
        // deserialize on the reset (empty object) state must not throw
        std::optional<std::string> value;
        EXPECT_NO_THROW(s.deserialize("authtype", value));
        EXPECT_FALSE(value.has_value());
    }
}

TEST_F(JsonSerializerTest, DeserializeWrongValueType)
{
    // Valid object, but value type does not match: get<string> on an
    // integer used to throw type_error.
    std::ofstream ofs(test_file, std::ios::trunc);
    ofs << R"({"authtype": 123})";
    ofs.close();

    JsonSerializer s(test_file);
    EXPECT_TRUE(s.load());
    std::optional<std::string> value;
    EXPECT_NO_THROW(s.deserialize("authtype", value));
    EXPECT_FALSE(value.has_value());
}

TEST_F(JsonSerializerTest, GetLeafNodeOnNonObject)
{
    JsonSerializer s(test_file, nlohmann::json::array({1, 2, 3}));
    EXPECT_NO_THROW({
        auto leaf = s.getLeafNode("authtype");
        EXPECT_FALSE(leaf.has_value());
    });
    EXPECT_NO_THROW(s.erase("authtype"));
}

TEST_F(JsonSerializerTest, LoadUserBypassedProtocolNull)
{
    // Real-world crash: file holding a per-user entry whose value is null,
    // as written for {"user_foo": {"bypassedprotocol": null}}.
    // JSON null is a valid "absent" value for optional outputs (mirroring
    // Users::load()), so it must parse to nullopt without throwing
    // (nlohmann type_error) and without discarding the file.
    std::ofstream ofs(test_file, std::ios::trunc);
    ofs << R"({"user_foo": {"bypassedprotocol": null}})";
    ofs.close();

    JsonSerializer s(test_file);
    EXPECT_TRUE(s.load());
    EXPECT_TRUE(std::filesystem::exists(test_file));
    std::optional<std::string> protocol;
    EXPECT_NO_THROW(
        s.deserialize("user_foo/bypassedprotocol", protocol));
    EXPECT_FALSE(protocol.has_value());

    // A null leaf clears a previously-set optional...
    protocol = "None";
    EXPECT_NO_THROW(
        s.deserialize("user_foo/bypassedprotocol", protocol));
    EXPECT_FALSE(protocol.has_value());

    // ...but leaves a non-optional output untouched.
    std::string plain = "keepme";
    EXPECT_NO_THROW(
        s.deserialize("user_foo/bypassedprotocol", plain));
    EXPECT_EQ(plain, "keepme");
}

TEST_F(JsonSerializerTest, LoadBareKeyValueWithoutBraces)
{
    // Same entry but missing the outer object braces, i.e. the file
    // literally contains: "user_foo": { "bypassedprotocol": null }
    // operator>> parses just the leading string without a parse_error,
    // which used to escape load() and crash later with type_error.
    std::ofstream ofs(test_file, std::ios::trunc);
    ofs << R"("user_foo": { "bypassedprotocol": null })";
    ofs.close();

    JsonSerializer s(test_file);
    EXPECT_NO_THROW(EXPECT_FALSE(s.load()));
    EXPECT_FALSE(std::filesystem::exists(test_file));
    std::optional<std::string> protocol;
    EXPECT_NO_THROW(
        s.deserialize("user_foo/bypassedprotocol", protocol));
    EXPECT_FALSE(protocol.has_value());
}

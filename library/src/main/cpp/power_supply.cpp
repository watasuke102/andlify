#include "power_supply.h"

#include <android/log.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

#include "path_rewrite.h"

namespace andlify {
namespace {
constexpr const char* kLogTag = "andlify-power-supply";

// android.os.BatteryManager constants
constexpr int kPluggedAc       = 1;
constexpr int kPluggedUsb      = 2;
constexpr int kPluggedWireless = 4;
constexpr int kPluggedDock     = 8;
constexpr int kUnknownValue    = INT_MIN;

struct Attribute {
  std::string name;
  std::string value;
};
struct Supply {
  const char*            name;
  std::vector<Attribute> attributes;
};

// Values of the Linux power supply class for BatteryManager.EXTRA_STATUS.
const char* StatusName(int status) {
  switch (status) {
    case 2:
      return "Charging";
    case 3:
      return "Discharging";
    case 4:
      return "Not charging";
    case 5:
      return "Full";
    default:
      return "Unknown";
  }
}

// Values of the Linux power supply class for BatteryManager.EXTRA_HEALTH.
const char* HealthName(int health) {
  switch (health) {
    case 2:
      return "Good";
    case 3:
      return "Overheat";
    case 4:
      return "Dead";
    case 5:
      return "Over voltage";
    case 6:
      return "Unspecified failure";
    case 7:
      return "Cold";
    default:
      return "Unknown";
  }
}

class IntentReader {
 public:
  IntentReader(JNIEnv* env, jobject intent) : env_(env), intent_(intent) {
    jclass intent_class = env_->GetObjectClass(intent_);
    if (intent_class == nullptr) {
      return;
    }
    get_int_ = env_->GetMethodID(
        intent_class, "getIntExtra", "(Ljava/lang/String;I)I");
    get_boolean_ = env_->GetMethodID(
        intent_class, "getBooleanExtra", "(Ljava/lang/String;Z)Z");
    get_string_ = env_->GetMethodID(intent_class, "getStringExtra",
        "(Ljava/lang/String;)Ljava/lang/String;");
    env_->DeleteLocalRef(intent_class);
    ok_ = get_int_ != nullptr && get_boolean_ != nullptr &&
          get_string_ != nullptr && !env_->ExceptionCheck();
  }

  /// @brief false if a method is missing or any call has thrown
  bool ok() const {
    return ok_;
  }

  int Int(const char* key, int fallback) {
    jstring   name  = Key(key);
    const int value = name != nullptr ? env_->CallIntMethod(
                                            intent_, get_int_, name, fallback) :
                                        fallback;
    Release(name);
    return value;
  }

  bool Bool(const char* key, bool fallback) {
    jstring    name  = Key(key);
    const bool value = name != nullptr && env_->CallBooleanMethod(intent_,
                                              get_boolean_, name, fallback);
    Release(name);
    return value;
  }

  std::string String(const char* key) {
    jstring name = Key(key);
    auto value = name != nullptr ? static_cast<jstring>(env_->CallObjectMethod(
                                       intent_, get_string_, name)) :
                                   nullptr;
    Release(name);
    if (value == nullptr) {
      return {};
    }
    std::string result;
    if (const char* utf8 = env_->GetStringUTFChars(value, nullptr)) {
      result = utf8;
      env_->ReleaseStringUTFChars(value, utf8);
    }
    env_->DeleteLocalRef(value);
    return result;
  }

 private:
  JNIEnv*   env_;
  jobject   intent_;
  jmethodID get_int_     = nullptr;
  jmethodID get_boolean_ = nullptr;
  jmethodID get_string_  = nullptr;
  bool      ok_          = false;

  jstring Key(const char* key) {
    if (!ok_) {
      return nullptr;
    }
    jstring name = env_->NewStringUTF(key);
    if (name == nullptr) {
      ok_ = false;
    }
    return name;
  }
  void Release(jstring name) {
    if (env_->ExceptionCheck()) {
      env_->ExceptionDescribe();
      env_->ExceptionClear();
      ok_ = false;
    }
    if (name != nullptr) {
      env_->DeleteLocalRef(name);
    }
  }
};

// Attributes whose values are unknown are omitted rather than given
// placeholder values, as sysfs omits attributes that a driver does not support.
bool ReadSupplies(JNIEnv* env, jobject intent, std::vector<Supply>* supplies) {
  IntentReader reader(env, intent);
  const int    level       = reader.Int("level", -1);
  const int    scale       = reader.Int("scale", -1);
  const int    voltage     = reader.Int("voltage", -1);
  const int    temperature = reader.Int("temperature", kUnknownValue);
  const int    cycle_count = reader.Int("android.os.extra.CYCLE_COUNT", -1);
  const int    plugged     = reader.Int("plugged", 0);
  Supply       battery{"battery", {}};
  auto&        attributes = battery.attributes;
  attributes.push_back({"type", "Battery"});
  attributes.push_back({"status", StatusName(reader.Int("status", 1))});
  attributes.push_back({"health", HealthName(reader.Int("health", 1))});
  attributes.push_back({"present", reader.Bool("present", false) ? "1" : "0"});
  if (level >= 0 && scale > 0) {
    attributes.push_back(
        {"capacity", std::to_string(std::min(level * 100 / scale, 100))});
  }
  if (const std::string technology = reader.String("technology");
      !technology.empty()) {
    attributes.push_back({"technology", technology});
  }
  if (voltage > 0) {
    // millivolts to microvolts
    attributes.push_back({"voltage_now",
        std::to_string(static_cast<long long>(voltage) * 1000)});
  }
  if (temperature != kUnknownValue) {
    // both are tenths of a degree Celsius
    attributes.push_back({"temp", std::to_string(temperature)});
  }
  if (cycle_count >= 0) {
    attributes.push_back({"cycle_count", std::to_string(cycle_count)});
  }
  if (!reader.ok()) {
    return false;
  }

  struct External {
    const char* name;
    const char* type;
    int         plugged;
  };
  // Linux has no dock supply type; a dock supplies mains power.
  const External externals[] = {
      {"ac",       "Mains",    kPluggedAc | kPluggedDock},
      {"usb",      "USB",      kPluggedUsb              },
      {"wireless", "Wireless", kPluggedWireless         },
  };
  supplies->clear();
  supplies->push_back(std::move(battery));
  for (const External& external : externals) {
    supplies->push_back({
        external.name,
        {{"type", external.type},
               {"online", (plugged & external.plugged) ? "1" : "0"}}
    });
  }
  for (Supply& supply : *supplies) {
    std::string uevent = std::string("POWER_SUPPLY_NAME=") + supply.name + "\n";
    for (const Attribute& attribute : supply.attributes) {
      std::string key = attribute.name;
      std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) {
        return std::toupper(c);
      });
      uevent += "POWER_SUPPLY_" + key + "=" + attribute.value + "\n";
    }
    for (Attribute& attribute : supply.attributes) attribute.value += "\n";
    supply.attributes.push_back({"uevent", std::move(uevent)});
  }
  return true;
}

// Must match the rootfs path used by the tracer, which is canonical.
bool BackingPath(const std::string& rootfs, std::string* path) {
  const std::string normalized = NormalizeRootfsPrefix(rootfs);
  if (char* canonical = realpath(normalized.c_str(), nullptr)) {
    *path = std::string(canonical) + kPowerSupplyBackingSuffix;
    free(canonical);
    return true;
  }
  if (errno != ENOENT) {
    return false;
  }
  // The rootfs may not be extracted yet; it will be created in this parent.
  const std::filesystem::path rootfs_path(normalized);
  char* parent = realpath(rootfs_path.parent_path().c_str(), nullptr);
  if (parent == nullptr) {
    return false;
  }
  *path = (std::filesystem::path(parent) / rootfs_path.filename()).string() +
          kPowerSupplyBackingSuffix;
  free(parent);
  return true;
}

bool MakeDirectory(const std::string& path) {
  if (mkdir(path.c_str(), 0755) != 0 && errno != EEXIST) {
    return false;
  }
  // The app umask would hide the usual sysfs modes from tracees.
  return chmod(path.c_str(), 0755) == 0;
}

// Writes the file in `staging`, outside the tree seen by tracees, and moves
// it to `path` so that readers never see partial contents.
bool ReplaceFile(const std::string& staging, const std::string& path,
    const std::string& content) {
  std::string temporary = staging + "/file.XXXXXX";
  const int   fd        = mkostemp(temporary.data(), O_CLOEXEC);
  if (fd < 0) {
    return false;
  }
  size_t written = 0;
  while (written < content.size()) {
    const ssize_t result =
        write(fd, content.data() + written, content.size() - written);
    if (result < 0 && errno == EINTR) {
      continue;
    }
    if (result <= 0) {
      const int error = errno;
      close(fd);
      unlink(temporary.c_str());
      errno = error;
      return false;
    }
    written += static_cast<size_t>(result);
  }
  if (fchmod(fd, 0444) != 0 || close(fd) != 0 ||
      rename(temporary.c_str(), path.c_str()) != 0) {
    const int error = errno;
    unlink(temporary.c_str());
    errno = error;
    return false;
  }
  return true;
}

bool WriteSupply(
    const std::string& staging, const std::string& root, const Supply& supply) {
  const std::string directory = root + "/" + supply.name;
  if (!MakeDirectory(directory)) {
    return false;
  }
  for (const Attribute& attribute : supply.attributes) {
    if (!ReplaceFile(
            staging, directory + "/" + attribute.name, attribute.value)) {
      return false;
    }
  }
  // Attributes missing from this intent must not keep earlier values.
  std::error_code error;
  for (std::filesystem::directory_iterator entries(directory, error), end;
      !error && entries != end; entries.increment(error)) {
    const std::string name = entries->path().filename().string();
    if (std::none_of(supply.attributes.begin(), supply.attributes.end(),
            [&](const Attribute& attribute) {
              return attribute.name == name;
            }) &&
        unlink(entries->path().c_str()) != 0) {
      return false;
    }
  }
  if (error) {
    errno = error.value();
    return false;
  }
  return true;
}
}  // namespace

bool PublishBatteryIntent(
    JNIEnv* env, jobject intent, const std::string& rootfs) {
  std::vector<Supply> supplies;
  if (env == nullptr || intent == nullptr ||
      !ReadSupplies(env, intent, &supplies)) {
    __android_log_print(
        ANDROID_LOG_ERROR, kLogTag, "Failed to read battery intent");
    return false;
  }
  std::string backing;
  if (!BackingPath(rootfs, &backing)) {
    __android_log_print(ANDROID_LOG_ERROR, kLogTag,
        "Failed to resolve rootfs %s: %s", rootfs.c_str(), strerror(errno));
    return false;
  }
  // Publications for one rootfs are not concurrent, so the staging directory
  // only holds remnants of an interrupted publication.
  const std::string staging = backing + ".staging";
  std::error_code   error;
  std::filesystem::remove_all(staging, error);
  if (error || mkdir(staging.c_str(), 0700) != 0) {
    __android_log_print(ANDROID_LOG_ERROR, kLogTag,
        "Failed to create staging directory %s: %s", staging.c_str(),
        error ? error.message().c_str() : strerror(errno));
    return false;
  }
  // The first publication appears at once, so tracees never see a partial
  // tree in place of the host directory.
  const bool        initial = access(backing.c_str(), F_OK) != 0;
  const std::string root    = initial ? staging + "/tree" : backing;
  bool              ok      = MakeDirectory(root);
  for (const Supply& supply : supplies) {
    ok = ok && WriteSupply(staging, root, supply);
  }
  ok = ok && (!initial || rename(root.c_str(), backing.c_str()) == 0);
  if (!ok) {
    __android_log_print(ANDROID_LOG_ERROR, kLogTag,
        "Failed to publish power supply to %s: %s", backing.c_str(),
        strerror(errno));
  }
  std::filesystem::remove_all(staging, error);
  return ok;
}

bool RemovePowerSupply(const std::string& rootfs) {
  std::string backing;
  if (!BackingPath(rootfs, &backing)) {
    __android_log_print(ANDROID_LOG_ERROR, kLogTag,
        "Failed to resolve rootfs %s: %s", rootfs.c_str(), strerror(errno));
    return false;
  }
  // Renaming first makes the host directory visible again at once.
  const std::string staging = backing + ".staging";
  std::error_code   error;
  std::filesystem::remove_all(staging, error);
  if (!error && rename(backing.c_str(), staging.c_str()) != 0 &&
      errno != ENOENT) {
    error = std::error_code(errno, std::generic_category());
  }
  if (!error) {
    std::filesystem::remove_all(staging, error);
  }
  if (error) {
    __android_log_print(ANDROID_LOG_ERROR, kLogTag,
        "Failed to remove power supply %s: %s", backing.c_str(),
        error.message().c_str());
    return false;
  }
  return true;
}
}  // namespace andlify

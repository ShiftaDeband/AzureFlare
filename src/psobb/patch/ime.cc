#include <console.hh>
#include <hook.hh>
#include <pattern.hh>

#include <settings/settings.hh>

#include "ime.hh"

namespace AzureFlare::Patches
{
    void IME::Patch()
    {
        PRINT_DEBUG("IME: Attempting to patch IME");

        auto ime = hook::pattern("50 E8 DE 0D 06 00 C3");
        ime.for_each_result([](hook::pattern_match i)
        {
            auto offset = i.get<std::uint32_t>();
            PRINT_DEBUG("IME: Found pattern for IME at 0x%p, patching", offset);

            int finalOffset = reinterpret_cast<std::uint32_t>(offset);
            
            if (Settings::DisableIMEInput) Utils::hook::write(finalOffset, { 0x33, 0xC0, 0xC3, 0x90, 0x90, 0x90, 0x90 });
        });

        ime.clear();
    }
}